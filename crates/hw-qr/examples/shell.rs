//! The Keycard Shell profile against the Shell's own firmware built for
//! this computer (`make shell-sim`, `packaging/shell-emu`): reads its
//! accounts and multisig keys, has it sign transactions and messages, gives
//! it multisigs and shows it addresses, all by the texts of the QR codes
//! and by the menu steps of the profile. This program is the Keycard: the
//! firmware asks it for keys and signatures as it asks the card.
//!
//!     shell /path/to/emulator

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{All, Keypair, Message, Scalar, Secp256k1};
use bitcoin::{Amount, Network, OutPoint, Psbt, Transaction, TxIn, TxOut, Txid};
use gallium_core::multisig::Policy;
use gallium_core::types::{Chain, ScriptType};
use gallium_core::wallet::Wallet;
use gallium_hw::proof::Proof;
use gallium_hw::testing;
use gallium_hw_qr::{KEYCARD_SHELL as SHELL, ur};

const SEED: &str = "all all all all all all all all all all all all";

struct Emulator {
    child: Child,
    to: ChildStdin,
    from: BufReader<ChildStdout>,
    master: Xpriv,
    secp: Secp256k1<All>,
}

/// What the device did after a menu choice.
#[derive(Debug, Default)]
struct Shown {
    /// Texts of the codes on its screen.
    codes: Vec<String>,
    /// Its notices (errors, and what an address check found).
    info: Vec<String>,
    /// A transaction's outputs as reviewed: amount, its own (change).
    outputs: Vec<(u64, bool)>,
    /// A message as reviewed, or a multisig setup.
    text: String,
    found: Option<bool>,
    /// How many of our codes it read before it had enough.
    read: usize,
}

/// A path as the card gets it: four bytes a step.
fn path_of(hex: &str) -> DerivationPath {
    let b = Vec::<u8>::from_hex(hex.trim_end_matches('.')).expect("path");
    b.chunks(4)
        .map(|c| ChildNumber::from(u32::from_be_bytes(c.try_into().expect("four bytes"))))
        .collect::<Vec<_>>()
        .into()
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() > 127 {
        out.push(0x81);
    }
    out.push(value.len() as u8);
    out.extend_from_slice(value);
    out
}

impl Emulator {
    fn start(program: &str) -> Emulator {
        let mut child = Command::new(program)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("the emulator starts");
        Emulator {
            to: child.stdin.take().expect("stdin"),
            from: BufReader::new(child.stdout.take().expect("stdout")),
            child,
            master: testing::master(SEED, Network::Bitcoin),
            secp: Secp256k1::new(),
        }
    }

    fn send(&mut self, line: &str) {
        writeln!(self.to, "{line}").expect("the emulator listens");
    }

    fn line(&mut self) -> String {
        let mut l = String::new();
        self.from.read_line(&mut l).expect("the emulator answers");
        assert!(!l.is_empty(), "the emulator ended: {:?}", self.child.wait());
        assert!(!l.starts_with("broken"), "{l}");
        l.trim_end().to_string()
    }

    /// The card's answers (status-keycard 4.0: EXPORT KEY and SIGN).
    fn card(&self, ask: &str) -> Vec<u8> {
        let words: Vec<&str> = ask.split(' ').collect();
        let key = self
            .master
            .derive_priv(&self.secp, &path_of(words[2]))
            .expect("derive");
        let public = key.private_key.public_key(&self.secp);
        let full = public.serialize_uncompressed();
        let mut out = match (words[0], words[1]) {
            ("export", kind) => {
                let inside = match kind {
                    "0" => tlv(0x81, &key.private_key.secret_bytes()),
                    "1" => tlv(0x80, &full),
                    _ => [tlv(0x80, &full), tlv(0x82, key.chain_code.as_bytes())].concat(),
                };
                tlv(0xa1, &inside)
            }
            ("sign", "0") => {
                let hash = <[u8; 32]>::from_hex(words[3]).expect("hash");
                let sig = self
                    .secp
                    .sign_ecdsa(&Message::from_digest(hash), &key.private_key);
                tlv(
                    0xa0,
                    &[tlv(0x80, &full), sig.serialize_der().to_vec()].concat(),
                )
            }
            // BIP340 (applet 4): the hash, then the key's tweak.
            ("sign", "3") => {
                let both = <[u8; 64]>::from_hex(words[3]).expect("hash and tweak");
                let (hash, tweak) = both.split_at(32);
                let pair = Keypair::from_secret_key(&self.secp, &key.private_key)
                    .add_xonly_tweak(
                        &self.secp,
                        &Scalar::from_be_bytes(tweak.try_into().expect("32")).expect("scalar"),
                    )
                    .expect("tweak");
                let sig = self.secp.sign_schnorr_no_aux_rand(
                    &Message::from_digest(hash.try_into().expect("32")),
                    &pair,
                );
                tlv(
                    0xa0,
                    &[tlv(0x80, &full), tlv(0x88, &sig.serialize())].concat(),
                )
            }
            other => panic!("card asked {other:?}"),
        };
        out.extend([0x90, 0x00]);
        out
    }

    /// Goes through the menu `steps` as Gallium words them, shows the
    /// camera `codes`, and says what the device did.
    fn run(&mut self, steps: &str, codes: &[String]) -> Shown {
        let steps: Vec<String> = steps
            .trim_end_matches('.')
            .split('→')
            .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect();
        self.send(&format!("do {}", steps.join(" > ")));
        let mut out = Shown::default();
        let mut codes = codes.iter();
        loop {
            let l = self.line();
            let (word, rest) = l.split_once(' ').unwrap_or((&l, ""));
            match word {
                "end" => return out,
                "card" => {
                    let answer = self.card(rest).to_lower_hex_string();
                    self.send(&format!("apdu {answer}"));
                }
                "scan" | "more" => match codes.next() {
                    Some(c) => {
                        out.read += 1;
                        let c = c.clone();
                        self.send(&format!("code {c}"));
                    }
                    None => {
                        out.info.push("not enough codes".into());
                        self.send("cancel");
                    }
                },
                "refused" => {
                    out.info.push(format!("code refused: {rest}"));
                    self.send("cancel");
                }
                "read" => (),
                "show" => out.codes.push(rest.to_string()),
                "info" => out.info.push(rest.to_string()),
                "found" => out.found = Some(rest == "1"),
                "output" => {
                    let w: Vec<&str> = rest.split(' ').collect();
                    out.outputs.push((w[0].parse().expect("sats"), w[1] == "1"));
                }
                "message" | "page" => {
                    out.text = String::from_utf8(Vec::from_hex(rest).expect("hex")).expect("text")
                }
                other => panic!("the emulator said {other}"),
            }
        }
    }
}

impl Drop for Emulator {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Reads a device's codes as the signer does. The first is left out: the
/// camera sees them from the middle, and mixed ones fill the gap.
fn scanned(codes: &[String]) -> (String, Vec<u8>) {
    let mut s = ur::Scanner::new();
    let skip = usize::from(codes.len() > 1);
    for c in &codes[skip..] {
        let got = s.receive(c).unwrap_or_else(|e| panic!("{e}: {codes:#?}"));
        if got == ur::Progress::Complete {
            let (t, m) = s.message().expect("message");
            return (t.to_string(), m.to_vec());
        }
    }
    panic!("{} codes do not make a message", codes.len());
}

/// The signer's codes for `len` bytes: size, and mixed ones after the
/// plain (`scan.rs`).
fn cut(len: usize) -> (usize, usize) {
    let f = SHELL.fragment(len).expect("short enough");
    (f, (len + 5).div_ceil(f).max(4))
}

/// `psbt` signed by the device; what it reviewed.
fn sign(e: &mut Emulator, psbt: &Psbt) -> (Psbt, Shown) {
    let bytes = SHELL.request(psbt).expect("within the limits");
    let (f, extra) = cut(bytes.len());
    let shown = e.run(SHELL.sign, &ur::psbt_parts(&bytes, f, extra));
    assert!(shown.info.is_empty(), "{:?}", shown.info);
    let (t, m) = scanned(&shown.codes);
    let signed = Psbt::deserialize(&ur::psbt_of(&t, &m).expect("psbt")).expect("psbt");
    (signed, shown)
}

fn main() {
    let program = std::env::args().nth(1).expect("the emulator's path");
    let e = &mut Emulator::start(&program);
    single_key(e, Network::Bitcoin);
    single_key(e, Network::Testnet);
    for st in ScriptType::MULTI {
        multisig(e, st);
    }
    limits(e);
}

fn single_key(e: &mut Emulator, network: Network) {
    let coin = if network == Network::Bitcoin { 0 } else { 1 };
    let chain = if coin == 0 {
        Chain::Mainnet
    } else {
        Chain::Testnet4
    };
    let shown = e.run(SHELL.export_on(network), &[]);
    let (t, m) = scanned(&shown.codes);
    let accounts = ur::accounts(&t, &m, network).expect("accounts");
    assert_eq!(accounts.len(), 4, "four kinds of account");
    let mut w = Wallet::watch_only("Shell", chain);
    for a in &accounts {
        let secret = e.master.derive_priv(&e.secp, &a.key.path).expect("derive");
        let mut key = Xpub::from_priv(&e.secp, &secret);
        key.network = network.into();
        assert_eq!(a.key.xpub, key, "m/{}", a.key.path);
        assert_eq!(a.key.fingerprint, e.master.fingerprint(&e.secp));
        w.add_account_xpub(
            "account",
            a.key.xpub,
            a.key.path.clone(),
            a.key.fingerprint,
            a.script_type,
        );
    }
    w.recompute();
    println!("{chain:?}: {} accounts", accounts.len());

    // The signing test of a new wallet, per account.
    let proofs = Proof::all(&w, None, false).expect("test transactions");
    for (proof, a) in proofs.iter().zip(&accounts) {
        let (signed, shown) = sign(e, &proof.psbt);
        proof.check(&signed).expect("signed");
        let back = &proof.psbt.unsigned_tx.output[0].script_pubkey;
        let own = !SHELL.shows_change(back);
        assert_eq!(shown.outputs, [(1, own)], "{:?}", a.script_type);
    }
    println!("{chain:?}: signing test");

    for (a, k) in accounts.iter().zip(w.keychains()) {
        let id = w.peek_fresh(k.id, false).expect("address");
        let address = w.addresses()[id].address.to_string();
        // An address, where the profile says the device finds it.
        let shown = e.run(SHELL.verify, std::slice::from_ref(&address));
        assert_eq!(
            shown.found == Some(true),
            SHELL.verifies(&a.key.path),
            "{address}: {:?}",
            shown.info
        );
        // A message, signed by its key.
        if a.script_type == ScriptType::P2tr {
            continue;
        }
        let (request, text) = ([7; 16], "Gallium: Grüße, 2 lines\nand more. ".repeat(6));
        let path = a.key.path.extend([ChildNumber::Normal { index: 0 }; 2]);
        let (f, extra) = cut(text.len() + 100);
        let codes = ur::message_parts(
            &request,
            text.as_bytes(),
            a.key.fingerprint,
            &path,
            f,
            extra,
        );
        let shown = e.run(SHELL.sign_message, &codes);
        assert_eq!(shown.text, text, "{:?}", shown.info);
        let (t, m) = scanned(&shown.codes);
        let raw = ur::message_signature(&t, &m, &request).expect("signature");
        w.message_signature_raw(id, &text, &raw, network)
            .expect("the address's signature");
        assert!(ur::message_signature(&t, &m, &[8; 16]).is_err(), "other id");
    }
    println!("{chain:?}: addresses and messages");
}

/// A 2-of-3 with the device as one key; mainnet only, as it exports.
fn multisig(e: &mut Emulator, st: ScriptType) {
    let network = Network::Bitcoin;
    let steps = SHELL.multisig_export_on(network).expect("on mainnet");
    let shown = e.run(steps, &[]);
    let (t, m) = scanned(&shown.codes);
    let key = ur::multisig_key(&t, &m, network, st).expect("multisig key");
    assert_eq!(key, testing::key(SEED, network, st));
    let policy = testing::policy_with(key.clone(), network, st);

    // The longest name Gallium writes.
    let setup = policy.setup_file(&"Family ".repeat(20));
    let (f, extra) = cut(setup.len());
    let shown = e.run(
        SHELL.multisig_import,
        &ur::bytes_parts(setup.as_bytes(), f, extra),
    );
    assert_eq!(shown.text, setup);
    assert_eq!(shown.info, ["Multisig imported"]);

    let mut w = Wallet::watch_only("Shell", Chain::Mainnet);
    w.add_multisig(policy.clone()).expect("multisig");
    w.recompute();
    let id = w.peek_fresh(w.keychains()[0].id, false).expect("address");
    let address = w.addresses()[id].address.to_string();
    let shown = e.run(SHELL.multisig_verify, &[address]);
    assert_eq!(shown.found, Some(true), "{:?}", shown.info);

    for proof in Proof::all(&w, Some(key.fingerprint), false).expect("test transactions") {
        let (signed, _) = sign(e, &proof.psbt);
        proof.check(&signed).expect("signed");
    }
    let mut psbt = testing::psbt(&policy, network);
    let (signed, shown) = sign(e, &psbt);
    assert_eq!(
        shown.outputs,
        [
            (120_000, false),
            (
                78_000,
                !SHELL.shows_change(&psbt.unsigned_tx.output[1].script_pubkey)
            )
        ]
    );
    gallium_core::device::take_signatures(&mut psbt, &signed).expect("same transaction");
    gallium_hw::check_signatures(&psbt).expect("valid signatures");
    assert!(testing::cosign(&mut psbt, testing::OTHERS[0], network));
    println!("{}: key, setup, address, signed and completed", st.short());
}

/// `n` native coins spent to `outs` outputs, each coin from a transaction
/// of `parent` outputs.
fn spend(e: &Emulator, n: usize, outs: usize, parent: usize) -> Psbt {
    let path: DerivationPath = "m/84'/0'/0'/0/0".parse().expect("path");
    let key = e.master.derive_priv(&e.secp, &path).expect("derive");
    let public = key.private_key.public_key(&e.secp);
    let spk = bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::CompressedPublicKey(public).wpubkey_hash());
    let out = |sats| TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: spk.clone(),
    };
    let tx = |input: Vec<TxIn>, output| Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input,
        output,
    };
    let from = |txid, vout| TxIn {
        previous_output: OutPoint { txid, vout },
        ..TxIn::default()
    };
    let parents: Vec<Transaction> = (0..n)
        .map(|i| {
            let txid = Txid::from_byte_array([i as u8 + 1; 32]);
            tx(vec![from(txid, 0)], vec![out(100_000); parent])
        })
        .collect();
    let unsigned = tx(
        parents.iter().map(|p| from(p.compute_txid(), 0)).collect(),
        vec![out(1_000); outs],
    );
    let mut psbt = Psbt::from_unsigned_tx(unsigned).expect("psbt");
    for (pin, p) in psbt.inputs.iter_mut().zip(parents) {
        pin.witness_utxo = Some(p.output[0].clone());
        pin.non_witness_utxo = Some(p);
        pin.bip32_derivation
            .insert(public, (e.master.fingerprint(&e.secp), path.clone()));
    }
    psbt
}

/// The limits of the profile are the firmware's.
fn limits(e: &mut Emulator) {
    let l = SHELL.limits.expect("limits");
    let signs = |e: &mut Emulator, psbt: &Psbt| {
        let (signed, shown) = sign(e, psbt);
        let mut ours = psbt.clone();
        let n = gallium_core::device::take_signatures(&mut ours, &signed).expect("same");
        assert_eq!(n, psbt.inputs.len());
        gallium_hw::check_signatures(&ours).expect("valid signatures");
        shown.read
    };
    signs(e, &spend(e, l.inputs, 2, 2));
    println!("limits: {} coins", l.inputs);
    signs(e, &spend(e, 2, l.outputs, 2));
    println!("limits: {} outputs", l.outputs);
    // Coins of large payouts: sent without them.
    let big = spend(e, 3, 2, 2_000);
    assert!(SHELL.request(&big).expect("short").len() < big.serialize().len());
    signs(e, &big);
    // The most codes, in the largest size.
    let most = l.codes * gallium_hw_qr::MAX_FRAGMENT;
    let mut full = spend(e, 1, 1, 700);
    while SHELL
        .request(&full)
        .is_ok_and(|b| b.len() == full.serialize().len())
    {
        let parent = full.inputs[0].non_witness_utxo.as_mut().expect("parent");
        parent.output.push(parent.output[0].clone());
        full.unsigned_tx.input[0].previous_output.txid = parent.compute_txid();
    }
    let parent = full.inputs[0].non_witness_utxo.as_mut().expect("parent");
    parent.output.pop();
    full.unsigned_tx.input[0].previous_output.txid = parent.compute_txid();
    assert!(most - full.serialize().len() < 200, "nearly full");
    let read = signs(e, &full);
    println!("limits: {read} codes");

    // One more than it takes, which the profile refuses first.
    for psbt in [spend(e, l.inputs + 1, 1, 1), spend(e, 1, l.outputs + 1, 1)] {
        assert!(SHELL.request(&psbt).is_err());
        let bytes = psbt.serialize();
        let shown = e.run(SHELL.sign, &ur::psbt_parts(&bytes, 200, 100));
        assert!(shown.codes.is_empty());
        println!("limits: one more: {:?}", shown.info);
    }
    let bytes = vec![0; most + 200];
    let shown = e.run(SHELL.sign, &ur::psbt_parts(&bytes, 200, 100));
    assert!(shown.codes.is_empty());
    println!("limits: one more code: {:?}", shown.info);

    // Seven keys.
    let network = Network::Bitcoin;
    let st = ScriptType::P2wshMulti;
    let mut keys = testing::policy(SEED, network, st).keys;
    for i in 0..4u32 {
        let m = Xpriv::new_master(network, &[i as u8 + 1; 32]).expect("master");
        keys.push(testing::key_of(&m, network, st));
    }
    for n in [l.keys, l.keys + 1] {
        let policy = Policy::new(2, keys[..n].to_vec(), st, network).expect("policy");
        let setup = policy.setup_file("Many");
        let (f, extra) = cut(setup.len());
        let codes = ur::bytes_parts(setup.as_bytes(), f, extra);
        let shown = e.run(SHELL.multisig_import, &codes);
        let taken = shown.info == ["Multisig imported"];
        assert_eq!(taken, SHELL.takes_keys(n).is_ok(), "{n}: {:?}", shown.info);
    }
    println!("limits: {} keys", l.keys);
}
