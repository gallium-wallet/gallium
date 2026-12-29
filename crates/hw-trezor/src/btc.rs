//! Bitcoin on a Trezor: account keys, addresses, message signatures, and
//! signing a PSBT. Trezor does not take PSBTs: it asks for the transaction
//! piece by piece (`TxRequest`), previous transactions included, and gives
//! back one signature per input; each is checked against the PSBT's own
//! transaction before it goes in.

use std::collections::HashMap;
use std::str::FromStr;

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{self, Secp256k1};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::{
    Address, Network, NetworkKind, Psbt, PublicKey, Script, ScriptBuf, Transaction, TxOut, Txid,
};
use gallium_core::device::{Account, AccountXpub};
use gallium_core::multisig::{MultiKey, Policy};
use gallium_core::types::ScriptType;
use gallium_hw::{Error, account_path};
use prost::Message;

use crate::client::{Client, decode};
use crate::proto::{self, input, output, request, ty};

/// Longest message Trezors sign (the Model One's limit; the others take
/// the same).
pub const MAX_MESSAGE: usize = 1024;

fn coin(network: Network) -> String {
    match network {
        Network::Bitcoin => "Bitcoin",
        Network::Regtest => "Regtest",
        _ => "Testnet",
    }
    .into()
}

fn numbers(path: &DerivationPath) -> Vec<u32> {
    path.into_iter().map(|c| u32::from(*c)).collect()
}

/// The input script type of a single-key account type.
pub fn input_type(t: ScriptType) -> Option<i32> {
    match t {
        ScriptType::P2pkh => Some(input::SPENDADDRESS),
        ScriptType::P2shP2wpkh => Some(input::SPENDP2SHWITNESS),
        ScriptType::P2wpkh => Some(input::SPENDWITNESS),
        ScriptType::P2tr => Some(input::SPENDTAPROOT),
        ScriptType::P2wshMulti | ScriptType::P2shP2wshMulti => None,
    }
}

fn bad(what: &str) -> Error {
    Error::Device(format!("Trezor: {what}"))
}

/// SLIP-132 keys (ypub, zpub, …) as plain xpub/tpub: some firmware sends
/// them although asked not to.
fn plain_xpub(s: &str) -> Result<Xpub, Error> {
    if let Ok(x) = Xpub::from_str(s) {
        return Ok(x);
    }
    let mut data = bitcoin::base58::decode_check(s).map_err(|_| bad("bad key"))?;
    if data.len() != 78 {
        return Err(bad("bad key"));
    }
    let version: [u8; 4] = match &data[..4] {
        // ypub, zpub, Ypub, Zpub
        [0x04, 0x9d, 0x7c, 0xb2]
        | [0x04, 0xb2, 0x47, 0x46]
        | [0x02, 0x95, 0xb4, 0x3f]
        | [0x02, 0xaa, 0x7e, 0xd3] => [0x04, 0x88, 0xb2, 0x1e],
        // upub, vpub, Upub, Vpub
        [0x04, 0x4a, 0x52, 0x62]
        | [0x04, 0x5f, 0x1c, 0xf6]
        | [0x02, 0x42, 0x89, 0xef]
        | [0x02, 0x57, 0x54, 0x83] => [0x04, 0x35, 0x87, 0xcf],
        _ => return Err(bad("bad key")),
    };
    data[..4].copy_from_slice(&version);
    Xpub::decode(&data).map_err(|_| bad("bad key"))
}

fn public_key(
    c: &mut Client,
    network: Network,
    path: &DerivationPath,
    script_type: i32,
) -> Result<proto::PublicKey, Error> {
    c.call(
        ty::GET_PUBLIC_KEY,
        &proto::GetPublicKey {
            address_n: numbers(path),
            show_display: None,
            coin_name: Some(coin(network)),
            script_type: Some(script_type),
            ignore_xpub_magic: Some(true),
        },
        ty::PUBLIC_KEY,
    )
}

/// The master key's fingerprint (of this session: a passphrase changes it).
pub fn root_fingerprint(c: &mut Client, network: Network) -> Result<Fingerprint, Error> {
    if let Some(fp) = c.root {
        return Ok(fp);
    }
    let path = account_path(ScriptType::P2pkh, network, 0);
    let k = public_key(c, network, &path, input::SPENDADDRESS)?;
    if let Some(fp) = k.root_fingerprint {
        return Ok(Fingerprint::from(fp.to_be_bytes()));
    }
    // Old firmware: the parent fingerprint of a first-level key.
    let first = DerivationPath::from(vec![path[0]]);
    let k = public_key(c, network, &first, input::SPENDADDRESS)?;
    Ok(Fingerprint::from(k.node.fingerprint.to_be_bytes()))
}

pub fn accounts(
    c: &mut Client,
    network: Network,
    wanted: &[(ScriptType, u32)],
) -> Result<Vec<Account>, Error> {
    let fingerprint = root_fingerprint(c, network)?;
    let mut out = Vec::new();
    for &(script_type, n) in wanted {
        let Some(t) = input_type(script_type) else {
            continue;
        };
        let path = account_path(script_type, network, n);
        let k = match public_key(c, network, &path, t) {
            Ok(k) => k,
            // Old firmware without taproot: left out.
            Err(Error::Device(_)) if script_type == ScriptType::P2tr => continue,
            Err(e) => return Err(e),
        };
        let xpub = plain_xpub(&k.xpub)?;
        if xpub.network != NetworkKind::from(network) || xpub.depth != 3 {
            return Err(Error::Device(format!(
                "Trezor: key for {path} is not an account key of this network"
            )));
        }
        out.push(Account {
            script_type,
            key: AccountXpub {
                fingerprint,
                path,
                xpub,
            },
        });
    }
    Ok(out)
}

pub fn show_address(
    c: &mut Client,
    network: Network,
    script_type: ScriptType,
    path: &DerivationPath,
) -> Result<String, Error> {
    let t = input_type(script_type).ok_or_else(|| {
        Error::Device(format!(
            "showing {} addresses on a Trezor comes later",
            script_type.short()
        ))
    })?;
    c.prompt(gallium_hw::Prompt::Confirm);
    let a: proto::Address = c.call(
        ty::GET_ADDRESS,
        &proto::GetAddress {
            address_n: numbers(path),
            coin_name: Some(coin(network)),
            show_display: Some(true),
            multisig: None,
            script_type: Some(t),
            chunkify: Some(true),
        },
        ty::ADDRESS,
    )?;
    Ok(a.address)
}

/// The extended public key at `path` with the master fingerprint.
pub fn key(c: &mut Client, network: Network, path: &DerivationPath) -> Result<MultiKey, Error> {
    let k = public_key(c, network, path, input::SPENDADDRESS)?;
    let fingerprint = match k.root_fingerprint {
        Some(fp) => Fingerprint::from(fp.to_be_bytes()),
        None => root_fingerprint(c, network)?,
    };
    let xpub = plain_xpub(&k.xpub)?;
    if xpub.network != NetworkKind::from(network) || usize::from(xpub.depth) != path.len() {
        return Err(Error::Device(format!(
            "Trezor: key for {path} is not of this network"
        )));
    }
    Ok(MultiKey {
        fingerprint,
        path: path.clone(),
        xpub,
    })
}

/// A key as Trezor takes it.
fn node(x: &Xpub) -> proto::HdNode {
    proto::HdNode {
        depth: u32::from(x.depth),
        fingerprint: u32::from_be_bytes(x.parent_fingerprint.to_bytes()),
        child_num: u32::from(x.child_number),
        chain_code: x.chain_code.to_bytes().to_vec(),
        public_key: x.public_key.serialize().to_vec(),
    }
}

/// The multisig at `change`/`index`, as Trezor takes it. `sorts`
/// ([`crate::client::Device::sorts_multisig`]): every account key in the
/// policy's order, and Trezor sorts the derived keys itself. Older firmware
/// ignores that field and derives the script in the order given (another
/// address, unless they happen to be in order), so it gets the account keys
/// in the order of the keys derived here. It still knows the change as the
/// inputs' multisig: it compares them whatever their order.
fn multisig(p: &Policy, change: bool, index: u32, sorts: bool) -> Result<proto::Multisig, Error> {
    let mut keys: Vec<&Xpub> = p.keys.iter().map(|k| &k.xpub).collect();
    if !sorts {
        let secp = Secp256k1::verification_only();
        let rest = [u32::from(change), index]
            .map(ChildNumber::from_normal_idx)
            .into_iter()
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| bad("index"))?;
        let mut derived = keys
            .into_iter()
            .map(|x| Ok((x.derive_pub(&secp, &rest)?.public_key.serialize(), x)))
            .collect::<Result<Vec<_>, bitcoin::bip32::Error>>()
            .map_err(|_| bad("bad key"))?;
        derived.sort_by_key(|(pk, _)| *pk);
        keys = derived.into_iter().map(|(_, x)| x).collect();
    }
    Ok(proto::Multisig {
        signatures: vec![Vec::new(); keys.len()],
        m: p.threshold as u32,
        nodes: keys.into_iter().map(node).collect(),
        address_n: vec![u32::from(change), index],
        pubkeys_order: sorts.then_some(proto::LEXICOGRAPHIC),
    })
}

fn multi_type(st: ScriptType) -> Option<i32> {
    match st {
        ScriptType::P2wshMulti => Some(input::SPENDWITNESS),
        ScriptType::P2shP2wshMulti => Some(input::SPENDP2SHWITNESS),
        _ => None,
    }
}

/// This Trezor's key in `p`, if it holds one.
fn own_key(c: &mut Client, network: Network, p: &Policy) -> Result<MultiKey, Error> {
    let fp = root_fingerprint(c, network)?;
    p.keys
        .iter()
        .find(|k| k.fingerprint == fp)
        .cloned()
        .ok_or_else(|| {
            Error::Device(format!(
                "this Trezor [{fp}] holds none of the multisig's keys (another passphrase?)"
            ))
        })
}

/// Shows the multisig's address at `change`/`index` on the Trezor.
pub fn show_multisig_address(
    c: &mut Client,
    network: Network,
    p: &Policy,
    change: bool,
    index: u32,
) -> Result<String, Error> {
    let t = multi_type(p.script_type).ok_or_else(|| bad("not a multisig type"))?;
    let k = own_key(c, network, p)?;
    let rest = [
        ChildNumber::from_normal_idx(u32::from(change)).map_err(|_| bad("index"))?,
        ChildNumber::from_normal_idx(index).map_err(|_| bad("index"))?,
    ];
    let ms = multisig(p, change, index, c.device.sorts_multisig())?;
    c.prompt(gallium_hw::Prompt::Confirm);
    let a: proto::Address = c.call(
        ty::GET_ADDRESS,
        &proto::GetAddress {
            address_n: numbers(&k.path.extend(rest)),
            coin_name: Some(coin(network)),
            show_display: Some(true),
            multisig: Some(ms),
            script_type: Some(t),
            chunkify: Some(true),
        },
        ty::ADDRESS,
    )?;
    Ok(a.address)
}

pub fn sign_message(
    c: &mut Client,
    network: Network,
    script_type: ScriptType,
    path: &DerivationPath,
    message: &[u8],
) -> Result<(u8, [u8; 64]), Error> {
    let t = match script_type {
        ScriptType::P2pkh | ScriptType::P2shP2wpkh | ScriptType::P2wpkh => input_type(script_type),
        _ => None,
    }
    .ok_or_else(|| {
        Error::Device(format!(
            "Trezor signs messages with legacy, nested segwit and segwit addresses, not {}",
            script_type.short()
        ))
    })?;
    if message.len() > MAX_MESSAGE {
        return Err(Error::Device(format!(
            "Trezor signs messages of up to {MAX_MESSAGE} bytes"
        )));
    }
    c.prompt(gallium_hw::Prompt::Confirm);
    let s: proto::MessageSignature = c.call(
        ty::SIGN_MESSAGE,
        &proto::SignMessage {
            address_n: numbers(path),
            message: message.to_vec(),
            coin_name: Some(coin(network)),
            script_type: Some(t),
            chunkify: Some(true),
        },
        ty::MESSAGE_SIGNATURE,
    )?;
    // Header byte (27 + recovery id + 4 compressed, + 4 or 8 for segwit
    // kinds, the Electrum/Trezor way), then r and s.
    if s.signature.len() != 65 || !(27..=42).contains(&s.signature[0]) {
        return Err(bad("bad message signature"));
    }
    let recid = (s.signature[0] - 27) & 3;
    let mut compact = [0u8; 64];
    compact.copy_from_slice(&s.signature[1..]);
    Ok((recid, compact))
}

/// A txid as Trezor writes it (the hex order, not the internal one).
fn hash_bytes(txid: &Txid) -> Vec<u8> {
    let mut b = txid.to_byte_array();
    b.reverse();
    b.to_vec()
}

fn txid_of(bytes: &[u8]) -> Option<Txid> {
    let mut b: [u8; 32] = bytes.try_into().ok()?;
    b.reverse();
    Some(Txid::from_byte_array(b))
}

/// What one input is, for Trezor and for checking its signature.
struct Spend {
    kind: i32,
    path: DerivationPath,
    /// The ECDSA key (not for taproot).
    key: Option<PublicKey>,
    utxo: TxOut,
    /// A multisig input: Trezor's description and the witness script.
    multi: Option<(proto::Multisig, ScriptBuf)>,
}

/// A multisig input or change output of `p` with our key: the key's
/// path and (change, index), once its scripts are checked to be `p`'s.
fn multi_place(
    p: &Policy,
    fp: Fingerprint,
    bip32: &std::collections::BTreeMap<secp256k1::PublicKey, (Fingerprint, DerivationPath)>,
    witness_script: Option<&ScriptBuf>,
    spk: &Script,
) -> Option<(DerivationPath, PublicKey, bool, u32)> {
    let secp = Secp256k1::verification_only();
    bip32.iter().find_map(|(pk, (f, path))| {
        if *f != fp {
            return None;
        }
        let (change, index) = p.locate(fp, path)?;
        let ws = p.witness_script(&secp, change, index)?;
        let ok = witness_script == Some(&ws)
            && gallium_core::multisig::script_pubkey(p.script_type, &ws).as_deref() == Some(spk);
        ok.then(|| (path.clone(), PublicKey::new(*pk), change, index))
    })
}

/// `sorts`: see [`multisig`].
fn spend(
    psbt: &Psbt,
    i: usize,
    fp: Fingerprint,
    ms: Option<&Policy>,
    sorts: bool,
) -> Result<Spend, Error> {
    let pin = &psbt.inputs[i];
    let op = psbt.unsigned_tx.input[i].previous_output;
    let utxo = pin
        .witness_utxo
        .clone()
        .or_else(|| {
            pin.non_witness_utxo
                .as_ref()
                .and_then(|t| t.output.get(op.vout as usize).cloned())
        })
        .ok_or_else(|| Error::Device(format!("input {i} has no amount")))?;
    let spk = &utxo.script_pubkey;
    let ours = |k: &(Fingerprint, DerivationPath)| k.0 == fp;
    let ecdsa = || {
        pin.bip32_derivation
            .iter()
            .find(|(_, k)| ours(k))
            .map(|(pk, (_, path))| (path.clone(), Some(PublicKey::new(*pk))))
    };
    let (kind, found) = if spk.is_p2tr() {
        let tap = pin
            .tap_key_origins
            .values()
            .find(|(leaves, k)| leaves.is_empty() && ours(k))
            .map(|(_, (_, path))| (path.clone(), None));
        (input::SPENDTAPROOT, tap)
    } else if spk.is_p2wpkh() {
        (input::SPENDWITNESS, ecdsa())
    } else if spk.is_p2sh() && pin.redeem_script.as_ref().is_some_and(|r| r.is_p2wpkh()) {
        (input::SPENDP2SHWITNESS, ecdsa())
    } else if spk.is_p2pkh() {
        (input::SPENDADDRESS, ecdsa())
    } else if spk.is_p2wsh() || spk.is_p2sh() {
        let p = ms.ok_or_else(|| {
            Error::Device(format!(
                "input {i} is a multisig, but this is no multisig wallet"
            ))
        })?;
        let kind = multi_type(p.script_type).ok_or_else(|| bad("not a multisig type"))?;
        let ws = pin.witness_script.as_ref();
        let (path, key, change, index) = multi_place(p, fp, &pin.bip32_derivation, ws, spk)
            .ok_or_else(|| {
                Error::Device(format!(
                    "input {i} is not of this multisig with this Trezor's key (another passphrase?)"
                ))
            })?;
        return Ok(Spend {
            kind,
            path,
            key: Some(key),
            utxo,
            multi: Some((
                multisig(p, change, index, sorts)?,
                ws.cloned().unwrap_or_default(),
            )),
        });
    } else {
        return Err(Error::Device(format!(
            "input {i}: a kind of script a Trezor does not sign"
        )));
    };
    let (path, key) = found.ok_or_else(|| {
        Error::Device(format!(
            "input {i} is not this Trezor's (another device, or another passphrase? Sign again to type it again)"
        ))
    })?;
    Ok(Spend {
        kind,
        path,
        key,
        utxo,
        multi: None,
    })
}

fn op_return_data(s: &Script) -> Vec<u8> {
    s.instructions()
        .skip(1)
        .filter_map(|i| i.ok()?.push_bytes().map(|b| b.as_bytes().to_vec()))
        .flatten()
        .collect()
}

fn tx_output(
    psbt: &Psbt,
    j: usize,
    fp: Fingerprint,
    network: Network,
    ms: Option<&Policy>,
    sorts: bool,
) -> Result<proto::TxOutput, Error> {
    let o = &psbt.unsigned_tx.output[j];
    let po = &psbt.outputs[j];
    let spk = &o.script_pubkey;
    let amount = o.value.to_sat();
    if spk.is_op_return() {
        return Ok(proto::TxOutput {
            amount,
            script_type: Some(output::PAYTOOPRETURN),
            op_return_data: Some(op_return_data(spk)),
            ..Default::default()
        });
    }
    // Multisig change: by path and the multisig, so Trezor checks it is
    // the same multisig as the inputs.
    if let Some(p) = ms
        && let Some((path, _, change, index)) =
            multi_place(p, fp, &po.bip32_derivation, po.witness_script.as_ref(), spk)
    {
        let kind = match p.script_type {
            ScriptType::P2shP2wshMulti => output::PAYTOP2SHWITNESS,
            _ => output::PAYTOWITNESS,
        };
        return Ok(proto::TxOutput {
            address_n: numbers(&path),
            amount,
            script_type: Some(kind),
            multisig: Some(multisig(p, change, index, sorts)?),
            ..Default::default()
        });
    }
    // Our own (change): by path, so Trezor checks it is its own. What it
    // pays to is checked again through the signatures.
    let ecdsa_path = po
        .bip32_derivation
        .values()
        .find(|k| k.0 == fp)
        .map(|k| k.1.clone());
    let tap_path = po
        .tap_key_origins
        .values()
        .find(|(leaves, k)| leaves.is_empty() && k.0 == fp)
        .map(|(_, k)| k.1.clone());
    let change = if spk.is_p2tr() {
        tap_path.map(|p| (output::PAYTOTAPROOT, p))
    } else if spk.is_p2wpkh() {
        ecdsa_path.map(|p| (output::PAYTOWITNESS, p))
    } else if spk.is_p2sh() && po.redeem_script.as_ref().is_some_and(|r| r.is_p2wpkh()) {
        ecdsa_path.map(|p| (output::PAYTOP2SHWITNESS, p))
    } else if spk.is_p2pkh() {
        ecdsa_path.map(|p| (output::PAYTOADDRESS, p))
    } else {
        None
    };
    if let Some((kind, path)) = change {
        return Ok(proto::TxOutput {
            address_n: numbers(&path),
            amount,
            script_type: Some(kind),
            ..Default::default()
        });
    }
    let address = Address::from_script(spk, network)
        .map_err(|_| Error::Device(format!("output {j} is not to an address a Trezor can show")))?;
    Ok(proto::TxOutput {
        address: Some(address.to_string()),
        amount,
        script_type: Some(output::PAYTOADDRESS),
        ..Default::default()
    })
}

fn ack_input(input: proto::TxInput) -> Vec<u8> {
    proto::TxAckInput {
        tx: proto::TxAckInputWrapper { input },
    }
    .encode_to_vec()
}

fn ack_output(output: proto::TxOutput) -> Vec<u8> {
    proto::TxAckOutput {
        tx: proto::TxAckOutputWrapper { output },
    }
    .encode_to_vec()
}

/// Answers a request about a previous transaction.
fn prev_answer(prev: &Transaction, kind: i32, idx: usize) -> Result<Vec<u8>, Error> {
    let gone = || bad("asked for a part of a previous transaction that is not there");
    Ok(match kind {
        request::TXMETA => proto::TxAckPrevMeta {
            tx: proto::PrevTx {
                version: prev.version.0 as u32,
                lock_time: prev.lock_time.to_consensus_u32(),
                inputs_count: prev.input.len() as u32,
                outputs_count: prev.output.len() as u32,
            },
        }
        .encode_to_vec(),
        request::TXINPUT => {
            let i = prev.input.get(idx).ok_or_else(gone)?;
            proto::TxAckPrevInput {
                tx: proto::TxAckPrevInputWrapper {
                    input: proto::PrevInput {
                        prev_hash: hash_bytes(&i.previous_output.txid),
                        prev_index: i.previous_output.vout,
                        script_sig: i.script_sig.to_bytes(),
                        sequence: i.sequence.0,
                    },
                },
            }
            .encode_to_vec()
        }
        request::TXOUTPUT => {
            let o = prev.output.get(idx).ok_or_else(gone)?;
            proto::TxAckPrevOutput {
                tx: proto::TxAckPrevOutputWrapper {
                    output: proto::PrevOutput {
                        amount: o.value.to_sat(),
                        script_pubkey: o.script_pubkey.to_bytes(),
                    },
                },
            }
            .encode_to_vec()
        }
        _ => return Err(bad("asked for something this wallet does not send")),
    })
}

/// Signs the PSBT's inputs on the Trezor (it shows the outputs and fee
/// and the user confirms there) and adds the signatures, each checked.
/// `ms`: the wallet's multisig, for a multisig wallet.
pub fn sign(
    c: &mut Client,
    psbt: &mut Psbt,
    network: Network,
    ms: Option<&Policy>,
) -> Result<(), Error> {
    let tx = psbt.unsigned_tx.clone();
    if tx.input.is_empty() || psbt.inputs.len() != tx.input.len() {
        return Err(bad("nothing to sign"));
    }
    let fp = root_fingerprint(c, network)?;
    let sorts = c.device.sorts_multisig();
    let spends = (0..tx.input.len())
        .map(|i| spend(psbt, i, fp, ms, sorts))
        .collect::<Result<Vec<_>, _>>()?;
    let inputs: Vec<proto::TxInput> = spends
        .iter()
        .zip(&tx.input)
        .map(|(s, i)| proto::TxInput {
            address_n: numbers(&s.path),
            prev_hash: hash_bytes(&i.previous_output.txid),
            prev_index: i.previous_output.vout,
            sequence: Some(i.sequence.0),
            script_type: Some(s.kind),
            multisig: s.multi.as_ref().map(|m| m.0.clone()),
            amount: s.utxo.value.to_sat(),
        })
        .collect();
    let outputs = (0..tx.output.len())
        .map(|j| tx_output(psbt, j, fp, network, ms, sorts))
        .collect::<Result<Vec<_>, _>>()?;
    let prevs: HashMap<Txid, &Transaction> = psbt
        .inputs
        .iter()
        .filter_map(|i| i.non_witness_utxo.as_ref())
        .map(|t| (t.compute_txid(), t))
        .collect();

    c.prompt(gallium_hw::Prompt::Confirm);
    let mut sigs: Vec<Option<Vec<u8>>> = vec![None; tx.input.len()];
    let start = proto::SignTx {
        outputs_count: tx.output.len() as u32,
        inputs_count: tx.input.len() as u32,
        coin_name: Some(coin(network)),
        version: Some(tx.version.0 as u32),
        lock_time: Some(tx.lock_time.to_consensus_u32()),
        chunkify: Some(true),
    };
    let (mut got, mut data) = c.call_raw(ty::SIGN_TX, &start.encode_to_vec())?;
    loop {
        if got != ty::TX_REQUEST {
            return Err(bad("unexpected answer while signing"));
        }
        let req: proto::TxRequest = decode(&data)?;
        if let Some(s) = req.serialized
            && let (Some(i), Some(sig)) = (s.signature_index, s.signature)
        {
            let slot = sigs
                .get_mut(i as usize)
                .ok_or_else(|| bad("signature for no input"))?;
            *slot = Some(sig);
        }
        let kind = req.request_type.unwrap_or(request::TXFINISHED);
        if kind == request::TXFINISHED {
            break;
        }
        let details = req.details.unwrap_or_default();
        let idx = details.request_index.unwrap_or(0) as usize;
        let answer = match details.tx_hash {
            None => match kind {
                request::TXINPUT => ack_input(
                    inputs
                        .get(idx)
                        .cloned()
                        .ok_or_else(|| bad("asked for no input"))?,
                ),
                request::TXOUTPUT => ack_output(
                    outputs
                        .get(idx)
                        .cloned()
                        .ok_or_else(|| bad("asked for no output"))?,
                ),
                _ => return Err(bad("asked for something this wallet does not send")),
            },
            Some(h) => {
                let txid = txid_of(&h).ok_or_else(|| bad("bad transaction id"))?;
                let prev = prevs.get(&txid).ok_or_else(|| {
                    Error::Device(format!(
                        "the Trezor needs the whole transaction {txid}, which the wallet did not include"
                    ))
                })?;
                prev_answer(prev, kind, idx)?
            }
        };
        (got, data) = c.call_raw(ty::TX_ACK, &answer)?;
    }
    add_signatures(psbt, &spends, &sigs)
}

/// Checks each signature against the PSBT's transaction and puts it in.
fn add_signatures(
    psbt: &mut Psbt,
    spends: &[Spend],
    sigs: &[Option<Vec<u8>>],
) -> Result<(), Error> {
    let secp = Secp256k1::verification_only();
    let tx = psbt.unsigned_tx.clone();
    let utxos: Vec<TxOut> = spends.iter().map(|s| s.utxo.clone()).collect();
    let mut cache = SighashCache::new(&tx);
    let wrong = |i: usize| {
        Error::Device(format!(
            "the Trezor's signature for input {i} does not fit: refused"
        ))
    };
    for (i, (s, sig)) in spends.iter().zip(sigs).enumerate() {
        let Some(sig) = sig else { continue };
        let spk = &s.utxo.script_pubkey;
        if s.kind == input::SPENDTAPROOT {
            let sig = bitcoin::taproot::Signature::from_slice(sig).map_err(|_| wrong(i))?;
            let hash = cache
                .taproot_key_spend_signature_hash(i, &Prevouts::All(&utxos), sig.sighash_type)
                .map_err(|_| wrong(i))?;
            let key = output_key(spk).ok_or_else(|| wrong(i))?;
            let msg = secp256k1::Message::from_digest(hash.to_byte_array());
            secp.verify_schnorr(&sig.signature, &msg, &key)
                .map_err(|_| wrong(i))?;
            if sig.sighash_type != TapSighashType::Default
                && sig.sighash_type != TapSighashType::All
            {
                return Err(wrong(i));
            }
            psbt.inputs[i].tap_key_sig = Some(sig);
            continue;
        }
        let key = s.key.ok_or_else(|| wrong(i))?;
        let der = secp256k1::ecdsa::Signature::from_der(sig).map_err(|_| wrong(i))?;
        let msg = match s.kind {
            _ if s.multi.is_some() => {
                let ws = &s.multi.as_ref().ok_or_else(|| wrong(i))?.1;
                let h = cache
                    .p2wsh_signature_hash(i, ws, s.utxo.value, EcdsaSighashType::All)
                    .map_err(|_| wrong(i))?;
                secp256k1::Message::from_digest(h.to_byte_array())
            }
            input::SPENDADDRESS => {
                let h = cache
                    .legacy_signature_hash(i, spk, EcdsaSighashType::All.to_u32())
                    .map_err(|_| wrong(i))?;
                secp256k1::Message::from_digest(h.to_byte_array())
            }
            _ => {
                // P2WPKH, or nested in P2SH: the witness program's script.
                let program = if s.kind == input::SPENDP2SHWITNESS {
                    psbt.inputs[i]
                        .redeem_script
                        .clone()
                        .ok_or_else(|| wrong(i))?
                } else {
                    spk.clone()
                };
                let h = cache
                    .p2wpkh_signature_hash(i, &program, s.utxo.value, EcdsaSighashType::All)
                    .map_err(|_| wrong(i))?;
                secp256k1::Message::from_digest(h.to_byte_array())
            }
        };
        secp.verify_ecdsa(&msg, &der, &key.inner)
            .map_err(|_| wrong(i))?;
        psbt.inputs[i].partial_sigs.insert(
            key,
            bitcoin::ecdsa::Signature {
                signature: der,
                sighash_type: EcdsaSighashType::All,
            },
        );
    }
    Ok(())
}

/// The key a taproot output pays to (its witness program).
fn output_key(spk: &Script) -> Option<secp256k1::XOnlyPublicKey> {
    let b = spk.as_bytes();
    (b.len() == 34 && spk.is_p2tr())
        .then(|| secp256k1::XOnlyPublicKey::from_slice(&b[2..]).ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txid_byte_order() {
        let t = Txid::from_str("0102030405060708091011121314151617181920212223242526272829303132")
            .unwrap();
        let b = hash_bytes(&t);
        assert_eq!(b[0], 0x01);
        assert_eq!(txid_of(&b), Some(t));
    }

    #[test]
    fn slip132_keys_become_plain() {
        // BIP-84 test vector account key, as zpub and as xpub.
        let zpub = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
        let x = plain_xpub(zpub).unwrap();
        assert_eq!(x.depth, 3);
        assert_eq!(x.network, NetworkKind::Main);
    }

    /// For firmware that cannot sort, the keys go in the order of the
    /// script at each address; for the others, always the same way.
    #[test]
    fn multisig_keys_sorted_for_old_firmware() {
        use gallium_hw::testing;
        let secp = Secp256k1::verification_only();
        let words = "all all all all all all all all all all all all";
        let p = testing::policy(words, Network::Testnet, ScriptType::P2wshMulti);
        let given: Vec<_> = p.keys.iter().map(|k| node(&k.xpub)).collect();
        let mut moved = 0;
        for (change, index) in [(false, 0), (false, 1), (true, 0), (true, 1)] {
            let new = multisig(&p, change, index, true).unwrap();
            assert_eq!(new.nodes, given);
            assert_eq!(new.pubkeys_order, Some(proto::LEXICOGRAPHIC));
            let old = multisig(&p, change, index, false).unwrap();
            assert_eq!(old.pubkeys_order, None);
            moved += usize::from(old.nodes != given);
            // The script in the order sent, as the old firmware makes it.
            let rest = [u32::from(change), index].map(|i| ChildNumber::Normal { index: i });
            let keys: Vec<PublicKey> = old
                .nodes
                .iter()
                .map(|n| {
                    let k = p.keys.iter().find(|k| node(&k.xpub) == *n).unwrap();
                    PublicKey::new(k.xpub.derive_pub(&secp, &rest).unwrap().public_key)
                })
                .collect();
            let mut script = bitcoin::script::Builder::new().push_int(2);
            for k in &keys {
                script = script.push_key(k);
            }
            let script = script
                .push_int(3)
                .push_opcode(bitcoin::opcodes::all::OP_CHECKMULTISIG)
                .into_script();
            assert_eq!(Some(script), p.witness_script(&secp, change, index));
        }
        assert!(moved > 0, "some address needs another order");
    }

    #[test]
    fn op_return_payload() {
        let s = bitcoin::ScriptBuf::new_op_return([1u8, 2, 3]);
        assert_eq!(op_return_data(&s), [1, 2, 3]);
    }

    #[test]
    fn coins() {
        assert_eq!(coin(Network::Bitcoin), "Bitcoin");
        assert_eq!(coin(Network::Signet), "Testnet");
        assert_eq!(coin(Network::Testnet4), "Testnet");
    }

    #[test]
    fn paths_as_numbers() {
        let h = |index| ChildNumber::Hardened { index };
        let p = DerivationPath::from(vec![h(84), h(0), h(0)]);
        assert_eq!(numbers(&p), [0x8000_0054, 0x8000_0000, 0x8000_0000]);
    }
}
