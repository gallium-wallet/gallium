//! Hardware wallets that talk only through QR codes (air-gapped).
//!
//! [`ur`] is the format most share (BC-UR), [`bbqr`] a Coldcard Q's; a
//! [`Profile`] is what differs
//! per device: its name, the steps to take on it, how it signs messages and
//! what it can take. The signer does the rest the same way for each: it
//! shows codes on its screen and reads the device's with the camera.

use bitcoin::bip32::{ChildNumber, DerivationPath};
use bitcoin::{Network, Psbt, Script};

pub mod bbqr;
pub mod ur;

/// Bytes per animated QR code: small enough for a phone-sized camera to
/// read off a laptop screen.
pub const FRAGMENT: usize = 60;

/// The same in BBQr: about as many characters as [`FRAGMENT`] in a UR.
pub const BBQR_FRAGMENT: usize = 100;

/// Most characters one QR code holds (version 40).
pub const MAX_TEXT: usize = 4296;

/// Most bytes put in one code for a device that takes few codes: beyond it
/// they get too dense for a small camera.
pub const MAX_FRAGMENT: usize = 200;

/// Most bytes a signature adds to a PSBT: its key's and its own record.
const SIGNATURE: usize = 110;

/// How a QR device takes a message to sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Messages {
    /// A plain-text code, `signmessage <path> ascii:<message>`; the
    /// signature comes back as base64 text.
    Text,
    /// UR codes: `btc-sign-request` out, `btc-signature` back.
    Request,
}

/// How a device writes and reads what takes more than one code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codes {
    Ur,
    /// BBQr; what fits in one code comes as plain text.
    Bbqr,
}

/// The most a device takes, where its firmware has a fixed limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Codes one message may be cut into.
    pub codes: usize,
    pub inputs: usize,
    pub outputs: usize,
    /// Keys of a multisig.
    pub keys: usize,
    /// It finds an address only in its first account, on mainnet.
    pub verifies_first: bool,
    /// It shows change to a script hash (nested segwit, a multisig) as
    /// one more payment.
    pub hash_change_shown: bool,
    /// It gives multisig keys for mainnet only.
    pub multisig_mainnet: bool,
}

/// One QR device: what the signer tells the user to do on it.
#[derive(Debug)]
pub struct Profile {
    /// Kept in the wallet file (see `gallium_core::types::DEVICES`).
    pub id: &'static str,
    pub name: &'static str,
    /// The device's menu steps to show its account export.
    pub export: &'static str,
    /// The same on a test network.
    pub export_test: &'static str,
    /// The device's menu steps to sign a transaction it is shown.
    pub sign: &'static str,
    /// The device's menu steps to sign a message it is shown.
    pub sign_message: &'static str,
    /// The device's menu steps to check an address it is shown.
    pub verify: &'static str,
    /// The same for an address of a multisig.
    pub multisig_verify: &'static str,
    /// The device's menu steps to show its multisig (BIP48) key.
    pub multisig_export: &'static str,
    /// What the device does with a multisig setup it is shown.
    pub multisig_import: &'static str,
    pub messages: Messages,
    pub codes: Codes,
    pub limits: Option<Limits>,
}

pub const PASSPORT: Profile = Profile {
    id: "passport",
    name: "Passport",
    // Envoy's export holds two accounts (bip84, bip86) and fits in about
    // a quarter of the codes of Sparrow's six (multisig included).
    export: "Manage Account\n→ Connect Wallet → Envoy\n(or Sparrow → Single-sig\n→ QR Code).",
    export_test: "Manage Account\n→ Connect Wallet → Envoy\n(or Sparrow → Single-sig\n→ QR Code).",
    sign: "Sign with QR Code.",
    sign_message: "Sign a Message,\nSign with QR Code",
    verify: "Verify Address",
    multisig_verify: "Verify Address",
    // `flows/connect_wallet_flow.py`: after the key, Passport asks for the
    // setup at once (Sparrow, Nunchuk and Keeper alike).
    multisig_export: "Manage Account\n→ Connect Wallet → Sparrow\n→ Multisig → QR Code.",
    // Or later, on its own: Settings → Bitcoin → Multisig → Import from
    // QR (`menus.py`, `ImportMultisigWalletFromQRFlow`; UR codes only).
    multisig_import: "scan it where Connect\nWallet asks, or Settings\n→ Bitcoin → Multisig\n→ Import from QR.",
    messages: Messages::Text,
    codes: Codes::Ur,
    limits: None,
};

/// Keycard Shell, from its firmware's source (keycard-tech/keycard-shell
/// b7c6f25, version 1.5.4): menus in `app/ui/menu.c` and `english.c`.
/// `make shell-sim` walks them in the firmware itself.
pub const KEYCARD_SHELL: Profile = Profile {
    id: "keycard-shell",
    name: "Keycard Shell",
    // The name fills the line: the steps start on the next.
    export: "\nConnect software wallet\n→ Bitcoin.",
    export_test: "\nConnect software wallet\n→ Others\n→ Bitcoin Testnet.",
    sign: "Scan QR.",
    sign_message: "Scan QR",
    verify: "Addresses\n→ Verify address",
    multisig_verify: "Addresses\n→ Bitcoin multisig\n→ Verify address",
    multisig_export: "\nConnect software wallet\n→ Bitcoin MultiSig.",
    multisig_import: "Addresses\n→ Bitcoin multisig\n→ Import multisig.",
    messages: Messages::Request,
    codes: Codes::Ur,
    limits: Some(Limits {
        // `ur/ur.h`, UR_MAX_PART_COUNT.
        codes: 128,
        // `bitcoin/bitcoin.h`, BTC_MAX_INPUTS and BTC_MAX_OUTPUTS.
        inputs: 40,
        outputs: 40,
        // `bitcoin/multisig.h`, MULTISIG_MAX_KEYS.
        keys: 6,
        // `core/core.c`, core_addresses_verify: account 0, ADDR_TYPES with
        // mainnet's coin type.
        verifies_first: true,
        // `core/core_btc.c`, core_btc_pubkey_matches_output: it compares
        // the hash of its key alone.
        hash_change_shown: true,
        // `core/core.c`, BIP44_BTC_MULTISIG_*: mainnet's coin type.
        multisig_mainnet: true,
    }),
};

/// Coldcard Q, the only Coldcard with a camera, from its firmware's source
/// (Coldcard/firmware 8ba875b): `shared/ux_q1.py`, `flow.py`, `export.py`.
/// `make coldcard-sim` runs it against the firmware itself.
pub const COLDCARD_Q: Profile = Profile {
    id: "coldcard-q",
    name: "Coldcard Q",
    export: "Advanced/Tools\n→ Export Wallet\n→ Generic JSON,\nthen the QR key.",
    // The network is a setting of its own.
    export_test: "Advanced/Tools\n→ Export Wallet\n→ Generic JSON,\nthen the QR key\n(set to Testnet first).",
    sign: "press QR.",
    sign_message: "press QR",
    verify: "press QR",
    multisig_verify: "press QR",
    multisig_export: "Advanced/Tools\n→ Export Wallet\n→ Generic JSON,\nthen the QR key.",
    multisig_import: "press QR,\nscan it, then approve it.",
    messages: Messages::Text,
    codes: Codes::Bbqr,
    limits: Some(Limits {
        codes: bbqr::MAX_CODES,
        inputs: usize::MAX,
        outputs: usize::MAX,
        // MAX_SIGNERS, `multisig.py`.
        keys: 15,
        verifies_first: false,
        hash_change_shown: false,
        multisig_mainnet: false,
    }),
};

pub const PROFILES: &[&Profile] = &[&PASSPORT, &KEYCARD_SHELL, &COLDCARD_Q];

/// The QR device with this id.
pub fn profile(id: &str) -> Option<&'static Profile> {
    PROFILES.iter().copied().find(|p| p.id == id)
}

/// A device's answer to `asked`, whatever it is written in: the PSBT with
/// its signatures, or, from a Coldcard Q that had all it needed, the
/// finished transaction. That one's signatures are checked here, against
/// what `asked` says it spends.
pub fn signed(kind: &str, data: &[u8], asked: &Psbt) -> Result<Psbt, String> {
    use gallium_core::device::{merge, parse_tx_bytes, parse_tx_text};
    let answer = match kind {
        "text" => parse_tx_text(std::str::from_utf8(data).map_err(|e| e.to_string())?.trim())?,
        k if k == bbqr::File::Transaction.kind() => parse_tx_bytes(data)?,
        _ => {
            let b = ur::psbt_of(kind, data).map_err(|e| e.to_string())?;
            return Psbt::deserialize(&b).map_err(|e| format!("PSBT: {e}"));
        }
    };
    let mut whole = asked.clone();
    let done = merge(&mut whole, answer).map_err(|e| e.to_string())?;
    match done.bad.first() {
        Some(i) => Err(format!("the signature for input {i} does not fit")),
        None => Ok(whole),
    }
}

impl Profile {
    /// Whether a single code of plain text may be this device's answer.
    pub fn plain(&self) -> bool {
        self.codes == Codes::Bbqr
    }

    /// Bytes per code for a message of `len` bytes: [`FRAGMENT`], or more
    /// where the device takes only so many codes. None: too long for it.
    pub fn fragment(&self, len: usize) -> Option<usize> {
        let Some(l) = self.limits else {
            return Some(FRAGMENT);
        };
        let need = match self.codes {
            // The CBOR header around a byte string is at most 5 bytes.
            Codes::Ur => (len + 5).div_ceil(l.codes).max(FRAGMENT),
            // Whole groups of 5 bytes.
            Codes::Bbqr => (len.div_ceil(l.codes).div_ceil(5) * 5).max(BBQR_FRAGMENT),
        };
        (need <= MAX_FRAGMENT).then_some(need)
    }

    /// `psbt` as the device is shown it; what to tell the user if it
    /// cannot take it. Too long for its codes, the segwit coins' previous
    /// transactions are left out: their signatures cover the amount, which
    /// stays in `witness_utxo`. Its answer, the same with its signatures,
    /// must fit too: Keycard Shell reads past a table when it needs more
    /// codes for it than it can take (`ur/sampler.c`, 1.5.4).
    pub fn request(&self, psbt: &Psbt) -> Result<Vec<u8>, String> {
        let whole = psbt.serialize();
        let Some(l) = self.limits else {
            return Ok(whole);
        };
        for (n, most, what) in [
            (psbt.inputs.len(), l.inputs, "coins"),
            (psbt.outputs.len(), l.outputs, "outputs"),
        ] {
            if n > most {
                return Err(format!(
                    "{} signs at most {most} {what} in one transaction; this one has {n}",
                    self.name
                ));
            }
        }
        let fits = |len: usize| self.fragment(len + SIGNATURE * psbt.inputs.len()).is_some();
        if fits(whole.len()) {
            return Ok(whole);
        }
        let mut short = psbt.clone();
        for i in &mut short.inputs {
            if i.witness_utxo.is_some() {
                i.non_witness_utxo = None;
            }
        }
        let short = short.serialize();
        if !fits(short.len()) {
            return Err(format!(
                "this transaction is too large for {}: spend fewer coins at once",
                self.name
            ));
        }
        Ok(short)
    }

    /// Whether the device shows this wallet's change to `script` as one
    /// more payment, not as its own.
    pub fn shows_change(&self, script: &Script) -> bool {
        self.limits.is_some_and(|l| l.hash_change_shown) && (script.is_p2sh() || script.is_p2wsh())
    }

    /// Whether the device can say that the address at `path` (or of the
    /// account at `path`) is its own.
    pub fn verifies(&self, path: &DerivationPath) -> bool {
        let first = ChildNumber::Hardened { index: 0 };
        !self.limits.is_some_and(|l| l.verifies_first)
            || matches!(path.as_ref(), [_, coin, account, ..] if *coin == first && *account == first)
    }

    /// What to do on the device with an address's code, a multisig's or not.
    pub fn verify_steps(&self, multisig: bool) -> String {
        let steps = if multisig {
            self.multisig_verify
        } else {
            self.verify
        };
        let scan = match self.codes {
            Codes::Ur => "then scan this code.",
            // Coldcard Q shows what it scanned and waits for the 1.
            Codes::Bbqr => "scan this code, then press 1.",
        };
        format!("On {}: {steps},\n{scan}", self.name)
    }

    /// The steps to show the accounts for `network`.
    pub fn export_on(&self, network: Network) -> &'static str {
        match network {
            Network::Bitcoin => self.export,
            _ => self.export_test,
        }
    }

    /// The steps to show the multisig key for `network`, if it has one.
    pub fn multisig_export_on(&self, network: Network) -> Result<&'static str, String> {
        if network != Network::Bitcoin && self.limits.is_some_and(|l| l.multisig_mainnet) {
            return Err(format!(
                "{} gives multisig keys only for mainnet",
                self.name
            ));
        }
        Ok(self.multisig_export)
    }

    /// Whether the device can hold a multisig of `keys` keys.
    pub fn takes_keys(&self, keys: usize) -> Result<(), String> {
        match self.limits {
            Some(l) if keys > l.keys => Err(format!(
                "{} takes a multisig of at most {} keys; this one has {keys}",
                self.name, l.keys
            )),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_within_the_device_limit() {
        assert_eq!(PASSPORT.fragment(1_000_000), Some(FRAGMENT));
        for len in [0, 1, 600, 7_675, 7_676, 20_000, 25_595] {
            let f = KEYCARD_SHELL.fragment(len).unwrap();
            assert!((FRAGMENT..=MAX_FRAGMENT).contains(&f));
            // The plain parts, without the mixed ones after them.
            let parts = ur::psbt_parts(&vec![7u8; len], f, 0);
            assert!(!parts.is_empty() && parts.len() <= 128, "{len}");
        }
        assert_eq!(KEYCARD_SHELL.fragment(7_675), Some(FRAGMENT));
        assert_eq!(KEYCARD_SHELL.fragment(25_596), None);
        for len in [1, 129_500, 129_501, 259_000] {
            let f = COLDCARD_Q.fragment(len).unwrap();
            assert!(f.is_multiple_of(5) && f <= MAX_FRAGMENT, "{len}");
            assert!(bbqr::parts(bbqr::File::Psbt, &vec![7; len], f).is_some());
        }
        assert_eq!(COLDCARD_Q.fragment(259_001), None);
    }

    #[test]
    fn transactions_within_the_device_limit() {
        use bitcoin::{Amount, ScriptBuf, Transaction, TxIn, TxOut};
        let psbt = |i: usize, o: usize| {
            Psbt::from_unsigned_tx(Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![TxIn::default(); i],
                output: vec![
                    TxOut {
                        value: Amount::from_sat(1),
                        script_pubkey: ScriptBuf::new(),
                    };
                    o
                ],
            })
            .unwrap()
        };
        let shell = &KEYCARD_SHELL;
        let full = psbt(40, 40);
        assert_eq!(shell.request(&full), Ok(full.serialize()));
        assert!(shell.request(&psbt(41, 1)).unwrap_err().contains("coins"));
        assert!(shell.request(&psbt(1, 41)).unwrap_err().contains("outputs"));
        assert!(PASSPORT.request(&psbt(300, 300)).is_ok());
        // One coin of a large payout (its previous transaction): left out
        // for a segwit coin, which has its amount; a legacy one needs it.
        let mut long = psbt(1, 1);
        long.inputs[0].non_witness_utxo = Some(psbt(1, 4_000).unsigned_tx);
        assert!(shell.request(&long).unwrap_err().contains("too large"));
        long.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::new(),
        });
        let sent = Psbt::deserialize(&shell.request(&long).unwrap()).unwrap();
        assert!(sent.inputs[0].non_witness_utxo.is_none());
        assert_eq!(sent.inputs[0].witness_utxo, long.inputs[0].witness_utxo);
        assert_eq!(sent.unsigned_tx, long.unsigned_tx);
        assert_eq!(PASSPORT.request(&long), Ok(long.serialize()));
        assert!(shell.takes_keys(6).is_ok() && shell.takes_keys(7).is_err());
        assert!(PASSPORT.takes_keys(15).is_ok());
        assert!(COLDCARD_Q.takes_keys(15).is_ok() && COLDCARD_Q.takes_keys(16).is_err());
    }

    /// A Coldcard Q's finished transaction is taken only with signatures
    /// that fit the one it was asked to sign.
    #[test]
    fn finished_transactions() {
        use gallium_core::types::ScriptType;
        use gallium_hw::testing::{OTHERS, cosign, master, policy_with, psbt};
        let (net, st) = (Network::Bitcoin, ScriptType::P2wshMulti);
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let words = "all all all all all all all all all all all all";
        let m = master(words, net);
        let path = gallium_core::multisig::bip48_path(0, 0, st).unwrap();
        let key = gallium_core::multisig::MultiKey {
            fingerprint: m.fingerprint(&secp),
            xpub: bitcoin::bip32::Xpub::from_priv(&secp, &m.derive_priv(&secp, &path).unwrap()),
            path,
        };
        let asked = psbt(&policy_with(key, net, st), net);
        let mut done = asked.clone();
        assert!(!cosign(&mut done, words, net));
        // Its part of the signatures, as a PSBT.
        let part = signed("bbqr-psbt", &done.serialize(), &asked).unwrap();
        assert_eq!(part, done);
        assert!(cosign(&mut done, OTHERS[0], net));
        let mut tx = done.extract_tx_unchecked_fee_rate();
        let raw = |tx: &bitcoin::Transaction| bitcoin::consensus::serialize(tx);
        let whole = signed("bbqr-transaction", &raw(&tx), &asked).unwrap();
        assert!(
            whole
                .inputs
                .iter()
                .all(|i| i.final_script_witness.is_some())
        );
        let hex = bitcoin::consensus::encode::serialize_hex(&tx).to_uppercase();
        assert_eq!(signed("text", hex.as_bytes(), &asked), Ok(whole));
        // A signature changed, another payment, and no transaction.
        let good = tx.clone();
        let mut w = tx.input[1].witness.to_vec();
        w[1][20] ^= 1;
        tx.input[1].witness = bitcoin::Witness::from_slice(&w);
        assert!(signed("bbqr-transaction", &raw(&tx), &asked).is_err());
        tx = good;
        tx.output[0].value += bitcoin::Amount::from_sat(1);
        assert!(signed("bbqr-transaction", &raw(&tx), &asked).is_err());
        assert!(signed("text", b"hello", &asked).is_err());
        assert!(signed("bbqr-text", &[], &asked).is_err());
    }

    #[test]
    fn addresses_the_device_finds() {
        for (path, shell) in [
            ("m/84'/0'/0'", true),
            ("m/86'/0'/0'/0/9", true),
            ("m/84'/0'/1'/0/0", false),
            ("m/84'/1'/0'", false),
            ("m/0'", false),
        ] {
            let path = path.parse().unwrap();
            assert_eq!(KEYCARD_SHELL.verifies(&path), shell, "{path}");
            assert!(PASSPORT.verifies(&path));
        }
    }

    #[test]
    fn steps_per_network() {
        let shell = &KEYCARD_SHELL;
        assert!(shell.export_on(Network::Signet).contains("Testnet"));
        assert!(!shell.export_on(Network::Bitcoin).contains("Testnet"));
        assert!(shell.multisig_export_on(Network::Bitcoin).is_ok());
        assert!(shell.multisig_export_on(Network::Testnet).is_err());
        assert!(PASSPORT.multisig_export_on(Network::Testnet).is_ok());
        assert_eq!(
            PASSPORT.verify_steps(false),
            "On Passport: Verify Address,\nthen scan this code."
        );
        assert!(shell.verify_steps(true).contains("multisig"));
        assert!(COLDCARD_Q.verify_steps(false).ends_with("then press 1."));
    }

    #[test]
    fn profiles_have_their_device() {
        for p in PROFILES {
            assert_eq!(gallium_core::types::device_name(p.id), p.name);
        }
    }
}
