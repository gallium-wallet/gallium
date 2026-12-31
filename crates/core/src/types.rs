//! Small shared types: networks, script types, compartments.

use bitcoin::secp256k1::{Secp256k1, Verification};
use bitcoin::{Address, CompressedPublicKey, Network, PublicKey, Script};

/// The network a wallet lives on. Fixed when the wallet is created.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Chain {
    Mainnet,
    Testnet4,
    Signet,
    Regtest,
}

impl Chain {
    pub const ALL: [Chain; 4] = [
        Chain::Mainnet,
        Chain::Testnet4,
        Chain::Signet,
        Chain::Regtest,
    ];

    /// The rust-bitcoin network used for address encoding. Testnet4 shares
    /// testnet3's address format.
    pub fn network(self) -> Network {
        match self {
            Chain::Mainnet => Network::Bitcoin,
            Chain::Testnet4 => Network::Testnet,
            Chain::Signet => Network::Signet,
            Chain::Regtest => Network::Regtest,
        }
    }

    /// BIP44 coin type: 0 on mainnet, 1 on every test network.
    pub fn coin_type(self) -> u32 {
        match self {
            Chain::Mainnet => 0,
            _ => 1,
        }
    }

    pub fn parse(s: &str) -> Option<Chain> {
        Chain::ALL
            .into_iter()
            .find(|c| c.name().eq_ignore_ascii_case(s))
    }

    pub fn name(self) -> &'static str {
        match self {
            Chain::Mainnet => "Mainnet",
            Chain::Testnet4 => "Testnet4",
            Chain::Signet => "Signet",
            Chain::Regtest => "Regtest",
        }
    }
}

/// Script types: the four single-key ones ([`ScriptType::ALL`]) and
/// multisig behind P2WSH or P2SH-P2WSH (see `multisig`), whose addresses
/// come from several keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ScriptType {
    P2pkh,
    P2shP2wpkh,
    P2wpkh,
    P2tr,
    P2wshMulti,
    P2shP2wshMulti,
}

impl ScriptType {
    pub const ALL: [ScriptType; 4] = [
        ScriptType::P2wpkh,
        ScriptType::P2tr,
        ScriptType::P2shP2wpkh,
        ScriptType::P2pkh,
    ];

    pub const MULTI: [ScriptType; 2] = [ScriptType::P2wshMulti, ScriptType::P2shP2wshMulti];

    /// BIP purpose for the standard derivation path of this type.
    pub fn purpose(self) -> u32 {
        match self {
            ScriptType::P2pkh => 44,
            ScriptType::P2shP2wpkh => 49,
            ScriptType::P2wpkh => 84,
            ScriptType::P2tr => 86,
            ScriptType::P2wshMulti | ScriptType::P2shP2wshMulti => 48,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ScriptType::P2pkh => "Legacy (P2PKH)",
            ScriptType::P2shP2wpkh => "Nested SegWit (P2SH-P2WPKH)",
            ScriptType::P2wpkh => "Native SegWit (P2WPKH)",
            ScriptType::P2tr => "Taproot (P2TR)",
            ScriptType::P2wshMulti => "Multisig (P2WSH)",
            ScriptType::P2shP2wshMulti => "Nested multisig (P2SH-P2WSH)",
        }
    }

    /// A short name (single-key and multisig types).
    pub fn parse(s: &str) -> Option<ScriptType> {
        ScriptType::ALL
            .into_iter()
            .chain(ScriptType::MULTI)
            .find(|t| t.short() == s)
    }

    /// A single-key type by its short name.
    pub fn parse_single(s: &str) -> Option<ScriptType> {
        ScriptType::ALL.into_iter().find(|t| t.short() == s)
    }

    pub fn short(self) -> &'static str {
        match self {
            ScriptType::P2pkh => "legacy",
            ScriptType::P2shP2wpkh => "nested",
            ScriptType::P2wpkh => "segwit",
            ScriptType::P2tr => "taproot",
            ScriptType::P2wshMulti => "multisig",
            ScriptType::P2shP2wshMulti => "nested-multisig",
        }
    }

    pub fn is_multisig(self) -> bool {
        matches!(self, ScriptType::P2wshMulti | ScriptType::P2shP2wshMulti)
    }

    /// Whether an uncompressed public key may be used (only legacy P2PKH).
    pub fn allows_uncompressed(self) -> bool {
        self == ScriptType::P2pkh
    }

    /// Estimated virtual size of one input of this type, signed (for
    /// multisig a 2-of-3 guess: see `multisig::input_vbytes`).
    pub fn input_vbytes(self) -> f64 {
        match self {
            ScriptType::P2pkh => 148.0,
            ScriptType::P2shP2wpkh => 91.0,
            ScriptType::P2wpkh => 68.0,
            ScriptType::P2tr => 57.5,
            ScriptType::P2wshMulti | ScriptType::P2shP2wshMulti => {
                crate::multisig::input_vbytes(self, 2, 3)
            }
        }
    }

    pub fn is_segwit(self) -> bool {
        self != ScriptType::P2pkh
    }

    /// The address of `pk` in this script type, or `None` when the type cannot
    /// use the key (segwit/taproot with an uncompressed key, multisig).
    pub fn address<C: Verification>(
        self,
        secp: &Secp256k1<C>,
        pk: &PublicKey,
        network: Network,
    ) -> Option<Address> {
        match self {
            ScriptType::P2pkh => Some(Address::p2pkh(pk, network)),
            ScriptType::P2shP2wpkh => {
                let c = CompressedPublicKey::try_from(*pk).ok()?;
                Some(Address::p2shwpkh(&c, network))
            }
            ScriptType::P2wpkh => {
                let c = CompressedPublicKey::try_from(*pk).ok()?;
                Some(Address::p2wpkh(&c, network))
            }
            ScriptType::P2tr => {
                if !pk.compressed {
                    return None;
                }
                Some(Address::p2tr(
                    secp,
                    pk.inner.x_only_public_key().0,
                    None,
                    network,
                ))
            }
            ScriptType::P2wshMulti | ScriptType::P2shP2wshMulti => None,
        }
    }
}

/// Whether a transaction's amounts are possible: every output, and their
/// sum, at most 21 million BTC (as consensus requires). Anything else
/// from a server or in a PSBT is refused, and sums of checked amounts
/// cannot overflow.
pub fn amounts_valid(tx: &bitcoin::Transaction) -> bool {
    let max = bitcoin::Amount::MAX_MONEY.to_sat();
    let mut total = 0u64;
    for o in &tx.output {
        let v = o.value.to_sat();
        if v > max {
            return false;
        }
        total += v;
        if total > max {
            return false;
        }
    }
    true
}

/// Estimated virtual size of an output paying to `spk`.
pub fn output_vbytes(spk: &Script) -> f64 {
    // value (8) + script length prefix (1) + script
    9.0 + spk.len() as f64
}

/// Transaction overhead in vbytes: version, locktime, segwit marker, and
/// the counts of inputs and outputs (three bytes each from 253 on).
pub fn tx_overhead_vbytes(segwit: bool, inputs: usize, outputs: usize) -> f64 {
    let counts = [inputs, outputs].map(|n| bitcoin::VarInt::from(n).size());
    let marker = if segwit { 0.5 } else { 0.0 };
    8.0 + marker + counts.iter().sum::<usize>() as f64
}

/// The largest transaction nodes pass on (400 000 weight units), less a
/// little for the estimate.
pub const MAX_STANDARD_VBYTES: f64 = 99_990.0;

/// Whether a coin can be spent in the block after `tip`: a mined one (from a
/// coinbase transaction) only from its 100th confirmation on.
pub fn mature(coinbase: bool, height: Option<u32>, tip: u32) -> bool {
    !coinbase || height.is_some_and(|h| tip.saturating_add(1) >= h.saturating_add(100))
}

/// Whether `spk` is a witness program Bitcoin has no rules for (yet):
/// anyone can spend what it is paid (BIP141).
pub fn no_rules_yet(spk: &Script) -> bool {
    use bitcoin::WitnessVersion::{V0, V1};
    match spk.witness_version() {
        None | Some(V0) => false,
        Some(V1) => !spk.is_p2tr(),
        Some(_) => true,
    }
}

/// The highest fee rate a transaction is built with, in sat/vB: far above
/// any ever needed, and low enough that no sum with a fee overflows.
pub const MAX_FEE_RATE: u32 = 10_000;

/// A fee rate a transaction can be built with (not NaN, not infinite).
pub fn fee_rate_ok(rate: f64) -> bool {
    (1.0..=f64::from(MAX_FEE_RATE)).contains(&rate)
}

pub type CompartmentId = u32;

/// A group of coins that must never be spent together with coins of another
/// compartment unless the user explicitly overrides it.
#[derive(Clone, Debug)]
pub struct Compartment {
    pub id: CompartmentId,
    pub name: String,
    pub color: [u8; 3],
}

/// Colours handed out to new compartments, in order.
pub const COMPARTMENT_COLORS: [[u8; 3]; 8] = [
    [0x8e, 0x9a, 0xaf],
    [0x4c, 0xa3, 0xdd],
    [0xe0, 0x9f, 0x3e],
    [0x5f, 0xb4, 0x6f],
    [0xb5, 0x7e, 0xdc],
    [0xd9, 0x5f, 0x76],
    [0x3e, 0xb8, 0xb0],
    [0xc9, 0xb2, 0x4a],
];

/// Hardware wallets a wallet can sign with: (id kept in the wallet file,
/// name shown).
pub const DEVICES: [(&str, &str); 10] = [
    ("passport", "Passport"),
    ("keycard-shell", "Keycard Shell"),
    ("keycard", "Keycard"),
    ("bitbox02", "BitBox02"),
    ("trezor", "Trezor"),
    ("ledger", "Ledger"),
    ("coldcard", "Coldcard"),
    ("coldcard-q", "Coldcard Q"),
    ("tapsigner", "TAPSIGNER"),
    ("tangem", "Tangem"),
];

/// Whether device `id` has a screen to show addresses on (a TAPSIGNER,
/// a Tangem card and a Keycard have none).
pub fn has_screen(id: &str) -> bool {
    is_hardware(id) && !matches!(id, "tapsigner" | "tangem" | "keycard")
}

/// Whether Gallium never ran with a real device `id` yet, only with an
/// emulator or a simulated one: said where it is chosen. The list in
/// `docs/HARDWARE.md` ("Not yet run on a real device") says the same.
pub fn untested(id: &str) -> bool {
    matches!(
        id,
        "keycard-shell" | "keycard" | "ledger" | "coldcard" | "coldcard-q" | "tapsigner"
    )
}

/// A seed in a key file of its own is recorded like a device:
/// `"keyfile:<id>"` (see `gallium_store::keyfile`).
pub const KEY_FILE_PREFIX: &str = "keyfile:";

/// The key-file id of a device entry, if it is a key file.
pub fn key_file_id(device: &str) -> Option<&str> {
    device.strip_prefix(KEY_FILE_PREFIX)
}

/// Whether a device entry is a real hardware wallet (not a key file).
pub fn is_hardware(device: &str) -> bool {
    key_file_id(device).is_none()
}

/// The name of a hardware wallet by its id (the id itself if unknown);
/// "key file" for a key file.
pub fn device_name(id: &str) -> &str {
    if key_file_id(id).is_some() {
        return "key file";
    }
    DEVICES
        .iter()
        .find(|(i, _)| *i == id)
        .map(|(_, n)| *n)
        .unwrap_or(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A device is called untested exactly while HARDWARE.md lists it as
    /// not yet run.
    #[test]
    fn untested_devices_are_those_hardware_md_lists() {
        let doc = include_str!("../../../docs/HARDWARE.md");
        let (_, list) = doc
            .split_once("## Not yet run on a real device")
            .expect("the list");
        for (id, name) in DEVICES {
            let listed = list
                .lines()
                .any(|l| l.starts_with(&format!("- {name} (anything")));
            assert_eq!(untested(id), listed, "{name}");
        }
    }
}
