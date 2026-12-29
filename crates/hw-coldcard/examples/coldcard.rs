//! The driver against Coldcard's own firmware in Coinkite's simulator, end
//! to end: `make coldcard-sim` starts a new one of each model, on mainnet,
//! with the seed of [`WORDS`], and runs this against it.
//!
//!     coldcard SOCKET

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use bitcoin::bip32::{DerivationPath, Fingerprint, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, Secp256k1, ecdsa};
use bitcoin::{Amount, Network};
use gallium_core::types::ScriptType;
use gallium_hw::testing::{OTHERS, cosign, master, policy_with, psbt};
use gallium_hw::{Driver, Error, Multisig, Prompt, Ui};
use gallium_hw_coldcard::Coldcard;
use gallium_hw_coldcard::emulator::Emulator;

const WORDS: &str = "all all all all all all all all all all all all";

/// Whoever looks at the simulator from beside.
struct Beside;

impl Ui for Beside {
    fn prompt(&self, _: Prompt) {}
    fn cancelled(&self) -> bool {
        false
    }
}

/// Reads the screen while something is to be confirmed there: presses the
/// key that goes with the text it finds.
struct User {
    card: Emulator,
    /// In the order they are to come.
    answers: Vec<(&'static str, &'static str)>,
    /// How many of them came; more than there are start over.
    given: Arc<AtomicUsize>,
    wallet: Option<Fingerprint>,
    watching: Mutex<Option<(Arc<AtomicBool>, JoinHandle<()>)>>,
}

impl User {
    fn new(card: &Emulator, answers: &[(&'static str, &'static str)]) -> User {
        User {
            card: card.clone(),
            answers: answers.to_vec(),
            given: Arc::default(),
            wallet: None,
            watching: Mutex::new(None),
        }
    }

    fn look_away(&self) {
        if let Some((stop, t)) = self.watching.lock().unwrap().take() {
            stop.store(true, Ordering::Relaxed);
            t.join().unwrap();
        }
    }

    /// Every answer was asked for, once.
    fn done(&self) {
        self.look_away();
        assert_eq!(self.given.load(Ordering::Relaxed), self.answers.len());
    }
}

impl Drop for User {
    fn drop(&mut self) {
        self.look_away();
    }
}

impl Ui for User {
    fn prompt(&self, p: Prompt) {
        self.look_away();
        if p != Prompt::Confirm {
            return;
        }
        let (card, answers) = (self.card.clone(), self.answers.clone());
        let (given, stop) = (self.given.clone(), Arc::new(AtomicBool::new(false)));
        let stopped = stop.clone();
        let watch = move || {
            while !stopped.load(Ordering::Relaxed) {
                let next = given.load(Ordering::Relaxed) % answers.len();
                let story = card.story(&Beside);
                if story.contains(answers[next].0) {
                    card.press(&Beside, answers[next].1);
                    given.fetch_add(1, Ordering::Relaxed);
                    // Until that text is gone.
                    while !stopped.load(Ordering::Relaxed) && card.story(&Beside) == story {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        };
        *self.watching.lock().unwrap() = Some((stop, std::thread::spawn(watch)));
    }
    fn cancelled(&self) -> bool {
        false
    }
    fn wallet(&self) -> Option<Fingerprint> {
        self.wallet
    }
}

fn refused<T: std::fmt::Debug>(r: Result<T, Error>, why: &str) {
    let e = r.unwrap_err().to_string();
    assert!(e.contains(why), "{e}");
    println!("  refused: {e}");
}

/// Python that keeps every text the simulator makes a QR code of.
const WATCH_CODES: &str = "\
import sys, uqr, qrs
class W:
    real = uqr
    seen = []
    Mode_ALPHANUMERIC = uqr.Mode_ALPHANUMERIC
    Mode_NUMERIC = uqr.Mode_NUMERIC
    Mode_BYTE = uqr.Mode_BYTE
    def make(self, t, **k):
        made = W.real.make(t, **k)
        W.seen.append(t if isinstance(t, str) else bytes(t).decode())
        return made
qrs.watch = W
sys.modules['uqr'] = qrs.uqr = W()";

/// A Coldcard Q without a cable: the codes it shows are read, and those
/// for it put where its scanner leaves them.
struct Q<'a>(&'a Emulator);

impl Q<'_> {
    const QR: &'static str = "\x11";
    const ENTER: &'static str = "\r";

    fn press(&self, key: &str) {
        self.0.press(&Beside, key);
        std::thread::sleep(Duration::from_millis(700));
    }

    fn home(&self) {
        for _ in 0..8 {
            self.0.press(&Beside, "\x1b");
            std::thread::sleep(Duration::from_millis(200));
        }
        self.0.run(
            &Beside,
            "sim_display.story = None\nimport qrs\nqrs.watch.seen.clear()",
        );
    }

    fn until(&self, text: &str) {
        let found = (0..60).any(|_| {
            std::thread::sleep(Duration::from_millis(200));
            self.0.story(&Beside).contains(text)
        });
        assert!(found, "no {text:?}: {}", self.0.story(&Beside));
    }

    /// What it shows, as the signer reads it: plain text, or its parts.
    fn read(&self) -> (String, Vec<u8>) {
        let mut scanner = gallium_hw_qr::ur::Scanner::new();
        for i in 0..100 {
            std::thread::sleep(Duration::from_millis(100));
            let one = format!(
                "import qrs\nif len(qrs.watch.seen) > {i}: RV.write(qrs.watch.seen[{i}].encode())"
            );
            let text = (0..100)
                .find_map(|_| {
                    let t = self.0.run(&Beside, &one);
                    std::thread::sleep(Duration::from_millis(50));
                    (!t.is_empty()).then_some(t)
                })
                .expect("a code");
            if !gallium_hw_qr::bbqr::is(&text) {
                println!(
                    "  one code, {} characters: {:.60}…{}",
                    text.len(),
                    text,
                    &text[text.len().saturating_sub(40)..]
                );
                return ("text".into(), text.into_bytes());
            }
            if scanner.receive(&text).unwrap() == gallium_hw_qr::ur::Progress::Complete {
                let (kind, data) = scanner.message().unwrap();
                println!("  {} codes, {kind}", i + 1);
                return (kind.into(), data.into());
            }
        }
        panic!("too many codes");
    }

    /// Its QR key, and the codes in front of it.
    fn scan(&self, codes: &[String]) {
        self.press(Self::QR);
        for c in codes {
            self.0.run(
                &Beside,
                &format!("import glob\nglob.SCAN._q.put_nowait({c:?}.encode())"),
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// What the signer does with a Coldcard Q, all of it by QR codes and with
/// the menu steps the signer names.
fn by_qr(card: &Emulator, net: Network) {
    use gallium_hw_qr::{COLDCARD_Q as P, bbqr, signed, ur};
    println!("== by QR codes");
    let secp = Secp256k1::new();
    let words = master(WORDS, net);
    let q = Q(card);
    // With names of its own, which the class then finds.
    let watch = format!("exec({WATCH_CODES:?}, {{}})");
    assert_eq!(card.run(&Beside, &watch), "");
    let codes =
        |file, data: &[u8]| bbqr::parts(file, data, P.fragment(data.len()).unwrap()).unwrap();

    // Advanced/Tools, Export Wallet, Generic JSON, QR.
    q.home();
    for key in ["t", "x", "G", Q::ENTER] {
        q.press(key);
    }
    q.until("Saves JSON file");
    q.press(Q::ENTER);
    q.press(Q::QR);
    let (kind, data) = q.read();
    let accounts = ur::accounts(&kind, &data, net).unwrap();
    assert_eq!(accounts.len(), 3);
    for a in &accounts {
        let x = Xpub::from_priv(&secp, &words.derive_priv(&secp, &a.key.path).unwrap());
        assert_eq!(a.key.xpub, x);
    }
    let own = ur::multisig_key(&kind, &data, net, ScriptType::P2wshMulti).unwrap();

    // The signing test on each account: it answers with a finished
    // transaction, checked here.
    use gallium_core::wallet::Wallet;
    let mut wallet = Wallet::watch_only("Q", gallium_core::types::Chain::Mainnet);
    for a in accounts {
        let k = a.key;
        wallet.add_account_xpub("account", k.xpub, k.path, k.fingerprint, a.script_type);
    }
    wallet.recompute();
    let proofs = gallium_hw::proof::Proof::all(&wallet, None, false).unwrap();
    for proof in &proofs {
        q.home();
        q.scan(&codes(bbqr::File::Psbt, &P.request(&proof.psbt).unwrap()));
        q.until("OK TO SEND?");
        q.press(Q::ENTER);
        let (kind, data) = q.read();
        let answer = signed(&kind, &data, &proof.psbt).unwrap();
        proof.check(&answer).unwrap();
        // One byte off, and it is refused.
        let mut psbt = proof.psbt.clone();
        psbt.unsigned_tx.output[0].value += Amount::from_sat(1);
        assert!(signed(&kind, &data, &psbt).is_err());
    }

    // A multisig from its setup file, then its part of a signature.
    // It has the same one from the cable, under another name: forgotten.
    let forget = "from glob import settings\nsettings.set('multisig', [])";
    assert_eq!(card.run(&Beside, forget), "");
    let policy = policy_with(own, net, ScriptType::P2wshMulti);
    q.home();
    q.scan(&codes(
        bbqr::File::Text,
        policy.setup_file("By codes").as_bytes(),
    ));
    q.until("Create new multisig wallet?");
    q.press(Q::ENTER);
    let mut p = psbt(&policy, net);
    q.home();
    q.scan(&codes(bbqr::File::Psbt, &P.request(&p).unwrap()));
    q.until("OK TO SEND?");
    q.press(Q::ENTER);
    let (kind, data) = q.read();
    let answer = signed(&kind, &data, &p).unwrap();
    gallium_core::device::check_signatures(&answer).unwrap();
    let gained = gallium_core::device::take_signatures(&mut p, &answer).unwrap();
    assert_eq!(gained, p.inputs.len());
    assert!(cosign(&mut p, OTHERS[0], net), "final");

    // An address of its own.
    let path: DerivationPath = "84'/0'/0'/0/3".parse().unwrap();
    let key = words
        .derive_priv(&secp, &path)
        .unwrap()
        .to_keypair(&secp)
        .public_key();
    let own = bitcoin::Address::p2wpkh(&bitcoin::CompressedPublicKey(key), net).to_string();
    q.home();
    q.scan(&[own.to_uppercase()]);
    q.until("verify ownership");
    q.press("1");
    q.until("Verified Address");

    // A message: the signature comes as one code of plain text.
    q.home();
    q.scan(&["signmessage m/84h/0h/0h/0/3 ascii:hello there".into()]);
    q.until("hello there");
    q.press(Q::ENTER);
    q.press(Q::QR);
    q.until("export signature QR only");
    q.press(Q::ENTER);
    let (kind, data) = q.read();
    assert_eq!(kind, "text");
    let sig = String::from_utf8(data).unwrap();
    let sig: bitcoin::sign_message::MessageSignature = {
        use bitcoin::base64::{Engine, engine::general_purpose::STANDARD};
        let mut raw = STANDARD.decode(sig).unwrap();
        // BIP137's header for a segwit address, as the library knows it.
        raw[0] -= 8;
        bitcoin::sign_message::MessageSignature::from_slice(&raw).unwrap()
    };
    let digest = bitcoin::sign_message::signed_msg_hash("hello there");
    assert_eq!(sig.recover_pubkey(&secp, digest).unwrap().inner, key);
    q.home();
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, socket] = &args[..] else {
        panic!("usage: coldcard SOCKET");
    };
    let net = Network::Bitcoin;
    let secp = Secp256k1::new();
    let card = Emulator(socket.into());
    let c = Coldcard::with(card.clone());
    let user = |a: &[(&'static str, &'static str)]| User::new(&card, a);
    let words = master(WORDS, net);
    let fp = words.fingerprint(&secp);
    assert!(c.present());

    println!("== accounts");
    let every = ScriptType::ALL.map(|t| (t, 1));
    let accounts = c.accounts(net, &every, &user(&[])).unwrap();
    assert_eq!(accounts.len(), 3, "all but taproot");
    for a in &accounts {
        let expected = Xpub::from_priv(&secp, &words.derive_priv(&secp, &a.key.path).unwrap());
        assert_eq!((a.key.xpub, a.key.fingerprint), (expected, fp));
        println!("  {} {}", a.key.path, a.key.xpub);
    }

    println!("== the wrong network, the wrong wallet");
    refused(c.accounts(Network::Testnet, &every, &user(&[])), "network");
    let mut other = user(&[]);
    other.wallet = Some(Fingerprint::from([1, 2, 3, 4]));
    refused(c.accounts(net, &every, &other), "another wallet");

    println!("== addresses");
    for a in &accounts {
        let at: DerivationPath = a.key.path.extend([0u32.into(), 7u32.into()]);
        let key = words.derive_priv(&secp, &at).unwrap();
        let key = bitcoin::CompressedPublicKey(key.to_keypair(&secp).public_key());
        let expected = match a.script_type {
            ScriptType::P2pkh => bitcoin::Address::p2pkh(key, net),
            ScriptType::P2wpkh => bitcoin::Address::p2wpkh(&key, net),
            _ => bitcoin::Address::p2shwpkh(&key, net),
        }
        .to_string();
        let u = user(&[("Compare this payment address", "x")]);
        assert_eq!(c.show_address(net, a.script_type, &at, &u), Ok(expected));
        u.done();
    }

    println!("== the signing test new wallets go through");
    let wanted: Vec<_> = accounts.iter().map(|a| (a.script_type, 0)).collect();
    let u = user(&[("to approve", "y")]);
    gallium_hw::testing::signing_test(&c, net, &wanted, &u);

    println!("== multisig, finished with another key");
    for st in ScriptType::MULTI {
        // Account 1: not the one the signing test had it keep.
        let path = gallium_core::multisig::device_path(c.id(), 0, 1, st).unwrap();
        let key = c.key(net, &path, &user(&[])).unwrap();
        let policy = policy_with(key, net, st);
        let name = if st == ScriptType::P2wshMulti {
            "Vault #1"
        } else {
            "Nested"
        };
        let ms = Multisig {
            name,
            policy: &policy,
        };
        let before = psbt(&policy, net);

        // It has one of the same keys' owners: it finds out only once
        // asked that it is another.
        let mut p = before.clone();
        let u = user(&[("Create new multisig wallet?", "x")]);
        // A real one says so for two seconds; the simulator does not wait.
        refused(c.sign_multisig(&mut p, net, ms, &u), "refused there");
        assert_eq!(p, before);

        let u = user(&[("Create new multisig wallet?", "y"), ("OK TO SEND?", "y")]);
        c.sign_multisig(&mut p, net, ms, &u).unwrap();
        assert!(cosign(&mut p, OTHERS[0], net), "final");
        u.done();

        let u = user(&[("Compare this payment address", "x")]);
        let expected = policy.address(&secp, true, 5, net).unwrap().to_string();
        assert_eq!(c.show_multisig_address(net, ms, true, 5, &u), Ok(expected));
        u.done();
        println!("  {}", st.short());
    }

    println!("== a large fee, and no");
    let path = gallium_core::multisig::device_path(c.id(), 0, 0, ScriptType::P2wshMulti).unwrap();
    let key = c.key(net, &path, &user(&[])).unwrap();
    let policy = policy_with(key, net, ScriptType::P2wshMulti);
    let ms = Multisig {
        name: "Signing test",
        policy: &policy,
    };
    let mut p = psbt(&policy, net);
    p.unsigned_tx.output[1].value = Amount::from_sat(8_000);
    let before = p.clone();
    let u = user(&[("nothing to press", "x")]);
    refused(c.sign_multisig(&mut p, net, ms, &u), "Network fee bigger");
    assert_eq!(p, before);
    let mut p = psbt(&policy, net);
    let u = user(&[("OK TO SEND?", "x")]);
    assert_eq!(c.sign_multisig(&mut p, net, ms, &u), Err(Error::Declined));

    println!("== its export files");
    let card_dir = std::path::Path::new(socket).with_file_name("work/MicroSD");
    let exports = [0, 1].map(|n| {
        let export = format!(
            "import ujson\nfrom export import generate_generic_export as g\nr = g({n})\nr = r[0] if isinstance(r, tuple) else r\nf = open('MicroSD/export-{n}.json', 'wt')\nf.write(r if isinstance(r, str) else ujson.dumps(r))\nf.close()"
        );
        card.run(&Beside, &export);
        std::fs::read_to_string(card_dir.join(format!("export-{n}.json"))).unwrap()
    });
    use gallium_hw_qr::ur;
    let read = ur::export_accounts(&exports, net).unwrap();
    assert_eq!(read.len(), 6);
    let usb = |n| c.accounts(net, &ScriptType::ALL.map(|t| (t, n)), &user(&[]));
    let usb = [usb(0).unwrap(), usb(1).unwrap()].concat();
    for a in &usb {
        assert!(read.contains(a), "{} is not in its file", a.key.path);
    }
    for st in ScriptType::MULTI {
        let path = gallium_core::multisig::device_path(c.id(), 0, 0, st).unwrap();
        let key = c.key(net, &path, &user(&[])).unwrap();
        assert_eq!(ur::multisig_json(&exports[0], net, st).unwrap(), key);
    }

    println!("== a file on its memory card");
    let before = psbt(&policy, net);
    std::fs::write(card_dir.join("gallium-1.psbt"), before.serialize()).unwrap();
    // Back to its first menu, whose first item is Ready To Sign; a Q has
    // a key for cancel and takes the item's letter.
    let q = card.run(
        &Beside,
        "import version\nRV.write(b'q' if version.has_qwerty else b'')",
    ) == "q";
    let (back, sign) = if q { ("\x1b", "r") } else { ("x", "y") };
    let pause = || std::thread::sleep(Duration::from_millis(500));
    // The simulator keeps the last text after it is gone.
    card.run(&Beside, "sim_display.story = None");
    let asked = (0..10).any(|_| {
        card.press(&Beside, back);
        pause();
        card.press(&Beside, sign);
        pause();
        pause();
        card.story(&Beside).contains("OK TO SEND?")
    });
    assert!(asked, "Ready To Sign: {}", card.story(&Beside));
    let u = user(&[("OK TO SEND?", "y")]);
    u.prompt(Prompt::Confirm);
    let files = || {
        std::fs::read_dir(&card_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
    };
    let signed = (0..100).find_map(|_| {
        std::thread::sleep(Duration::from_millis(200));
        files().find(|p| p.to_string_lossy().ends_with("-part.psbt"))
    });
    u.done();
    std::thread::sleep(Duration::from_secs(1));
    let signed = std::fs::read(signed.expect("its signed file")).unwrap();
    let signed = gallium_core::device::parse_tx_file(&signed).unwrap();
    let mut p = before;
    let merged = gallium_core::device::merge(&mut p, signed).unwrap();
    assert!(merged.bad.is_empty() && !merged.complete);
    assert!(cosign(&mut p, OTHERS[0], net), "final");
    card.press(&Beside, back);

    if q {
        by_qr(&card, net);
    }

    println!("== a message");
    let path: DerivationPath = "84'/0'/0'/0/3".parse().unwrap();
    let u = user(&[("hello there", "y")]);
    let text = "hello there";
    let (id, sig) = c
        .sign_message(net, ScriptType::P2wpkh, &path, text.as_bytes(), &u)
        .unwrap();
    let digest = bitcoin::sign_message::signed_msg_hash(text).to_byte_array();
    let id = ecdsa::RecoveryId::from_i32(id.into()).unwrap();
    let sig = ecdsa::RecoverableSignature::from_compact(&sig, id).unwrap();
    let key = secp.recover_ecdsa(&Message::from_digest(digest), &sig);
    let expected = words.derive_priv(&secp, &path).unwrap();
    assert_eq!(key.unwrap(), expected.to_keypair(&secp).public_key());

    println!("== the texts it signs are the ones the driver sends");
    for text in [
        "a",
        "ab",
        " ab",
        "ab ",
        "a  b",
        "a   b",
        "a\nb",
        "é",
        &"x".repeat(240),
        &"x".repeat(241),
    ] {
        let ours = gallium_hw_coldcard::message_problem(text.as_bytes()).is_none();
        let check = format!(
            "from msgsign import validate_text_for_signing as v\ntry:\n v(bytes({:?}))\n RV.write(b'yes')\nexcept Exception: RV.write(b'no')",
            text.as_bytes()
        );
        let its = card.run(&Beside, &check);
        assert_eq!(its == "yes", ours, "{text:?}: {its}");
    }

    println!("== twelve steps, and thirteen");
    let deep = |n| DerivationPath::from(vec![0u32.into(); n]);
    c.key(net, &deep(12), &user(&[])).unwrap();
    refused(c.key(net, &deep(13), &user(&[])), "at most 12 steps");

    println!("all passed");
}
