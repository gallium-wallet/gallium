//! "Bitcoin Signed Message" signing and verification.
//!
//! Uses the BIP-137 header byte so the signature says which address type it
//! is for: 27–30 legacy uncompressed, 31–34 legacy compressed, 35–38
//! P2SH-P2WPKH, 39–42 P2WPKH. Electrum signs segwit addresses with 31–34, so
//! verification accepts that too. Taproot needs BIP-322 (later milestone).

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sign_message::signed_msg_hash;
use bitcoin::{Address, Network, PublicKey};

use crate::types::ScriptType;
use crate::wallet::{AddrId, Wallet};

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum MessageError {
    #[error("Taproot addresses need BIP-322 message signing, which comes in a later milestone")]
    Taproot,
    #[error("the signature is not valid base64 of 65 bytes")]
    Encoding,
    #[error("unknown signature header byte {0}")]
    Header(u8),
    #[error("the signature does not match any public key")]
    Recover,
    #[error("no key for this address")]
    NoKey,
}

impl Wallet {
    /// The BIP-137 header base for one of our addresses (the recovery id
    /// is added to it).
    fn header_base(&self, addr: AddrId) -> Result<u8, MessageError> {
        let info = &self.addrs[addr];
        Ok(match info.script_type {
            ScriptType::P2pkh if info.pubkey.ok_or(MessageError::NoKey)?.compressed => 31,
            ScriptType::P2pkh => 27,
            ScriptType::P2shP2wpkh => 35,
            ScriptType::P2wpkh => 39,
            ScriptType::P2tr => return Err(MessageError::Taproot),
            ScriptType::P2wshMulti | ScriptType::P2shP2wshMulti => {
                return Err(MessageError::NoKey);
            }
        })
    }

    /// A signature made elsewhere (a hardware wallet: recovery id and the
    /// 64-byte compact signature) as base64 BIP-137, once it is checked to
    /// be by this address's key for `message`.
    pub fn message_signature(
        &self,
        addr: AddrId,
        message: &str,
        recid: u8,
        compact: &[u8],
        network: Network,
    ) -> Result<String, MessageError> {
        if recid > 3 || compact.len() != 64 {
            return Err(MessageError::Encoding);
        }
        let mut out = Vec::with_capacity(65);
        out.push(self.header_base(addr)? + recid);
        out.extend_from_slice(compact);
        let sig = B64.encode(out);
        let info = &self.addrs[addr];
        let pk = info.pubkey.ok_or(MessageError::NoKey)?;
        let address = info
            .script_type
            .address(&self.secp, &pk, network)
            .ok_or(MessageError::NoKey)?;
        match verify_message(&address, &sig, message, network)? {
            true => Ok(sig),
            false => Err(MessageError::Recover),
        }
    }

    /// A whole signature from a device that hands it back as base64 text
    /// (Passport over QR: 65 bytes, any header from 27 to 42, Electrum
    /// style for segwit too), as our BIP-137 text once it is checked.
    pub fn message_signature_text(
        &self,
        addr: AddrId,
        message: &str,
        text: &str,
        network: Network,
    ) -> Result<String, MessageError> {
        let raw = B64
            .decode(text.trim())
            .map_err(|_| MessageError::Encoding)?;
        self.message_signature_raw(addr, message, &raw, network)
    }

    /// The same for a device that hands back the 65 bytes themselves
    /// (Keycard Shell).
    pub fn message_signature_raw(
        &self,
        addr: AddrId,
        message: &str,
        raw: &[u8],
        network: Network,
    ) -> Result<String, MessageError> {
        if raw.len() != 65 {
            return Err(MessageError::Encoding);
        }
        if !(27..=42).contains(&raw[0]) {
            return Err(MessageError::Header(raw[0]));
        }
        self.message_signature(addr, message, (raw[0] - 27) % 4, &raw[1..], network)
    }

    /// Signs `message` with the key of one of our addresses; returns base64.
    pub fn sign_message(
        &self,
        addr: AddrId,
        message: &str,
        secrets: &crate::secrets::Secrets,
    ) -> Result<String, MessageError> {
        let info = &self.addrs[addr];
        let base = self.header_base(addr)?;
        let mut sk = self.keychains[info.keychain as usize]
            .private_key(&self.secp, info.path, secrets)
            .ok_or(MessageError::NoKey)?;
        let msg = Message::from_digest(signed_msg_hash(message).to_byte_array());
        let sig = self.secp.sign_ecdsa_recoverable(&msg, &sk.inner);
        sk.inner.non_secure_erase();
        let (recid, compact) = sig.serialize_compact();
        let mut out = Vec::with_capacity(65);
        out.push(base + recid.to_i32() as u8);
        out.extend_from_slice(&compact);
        Ok(B64.encode(out))
    }
}

/// Checks a signed message against an address. `Ok(false)` means the
/// signature is well formed but made by a different key.
pub fn verify_message(
    address: &Address,
    signature: &str,
    message: &str,
    network: Network,
) -> Result<bool, MessageError> {
    let bytes = B64
        .decode(signature.trim())
        .map_err(|_| MessageError::Encoding)?;
    if bytes.len() != 65 {
        return Err(MessageError::Encoding);
    }
    let header = bytes[0];
    let (recid, compressed, types): (u8, bool, &[ScriptType]) = match header {
        27..=30 => (header - 27, false, &[ScriptType::P2pkh]),
        31..=34 => (
            header - 31,
            true,
            &[
                ScriptType::P2pkh,
                ScriptType::P2wpkh,
                ScriptType::P2shP2wpkh,
            ],
        ),
        35..=38 => (header - 35, true, &[ScriptType::P2shP2wpkh]),
        39..=42 => (header - 39, true, &[ScriptType::P2wpkh]),
        h => return Err(MessageError::Header(h)),
    };
    let recid = RecoveryId::from_i32(recid as i32).map_err(|_| MessageError::Header(header))?;
    let sig = RecoverableSignature::from_compact(&bytes[1..], recid)
        .map_err(|_| MessageError::Encoding)?;
    let secp = Secp256k1::verification_only();
    let msg = Message::from_digest(signed_msg_hash(message).to_byte_array());
    let inner = secp
        .recover_ecdsa(&msg, &sig)
        .map_err(|_| MessageError::Recover)?;
    let pk = PublicKey { compressed, inner };
    Ok(types
        .iter()
        .filter_map(|t| t.address(&secp, &pk, network))
        .any(|a| &a == address))
}
