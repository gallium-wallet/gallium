//! The driver against Keycard's own applet in a card simulator, end to
//! end: `make keycard-sim` starts one new card for each applet version and
//! runs this against it.
//!
//!     keycard SOCKET VERSION

use std::collections::VecDeque;
use std::sync::Mutex;

use bitcoin::bip32::{DerivationPath, Fingerprint, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1, SecretKey, ecdsa};
use bitcoin::{Network, Psbt};
use gallium_core::types::ScriptType;
use gallium_hw::testing::{OTHERS, cosign, master, policy_with, psbt};
use gallium_hw::{Ask, Driver, Error, Multisig, Prompt, Ui, Zeroizing};
use gallium_hw_keycard::emulator::{Emulator, certify, load, set_up};
use gallium_hw_keycard::{Keycard, identify};

const WORDS: &str = "all all all all all all all all all all all all";
const PIN: &str = "123456";
/// Opens a wallet of its own.
const SECOND: &str = "654321";

/// Types these PINs in turn, then gives up.
#[derive(Default)]
struct User {
    pins: Mutex<VecDeque<&'static str>>,
    asked: Mutex<Vec<(Option<u8>, bool)>>,
    wallet: Option<Fingerprint>,
}

impl User {
    fn new(pins: &[&'static str]) -> User {
        User {
            pins: Mutex::new(pins.iter().copied().collect()),
            ..User::default()
        }
    }
}

impl Ui for User {
    fn prompt(&self, _: Prompt) {}
    fn cancelled(&self) -> bool {
        false
    }
    fn wallet(&self) -> Option<Fingerprint> {
        self.wallet
    }
    fn ask(&self, what: Ask) -> Result<Zeroizing<String>, Error> {
        let Ask::Pin { left, again, .. } = what else {
            panic!("asked {what:?}");
        };
        self.asked.lock().unwrap().push((left, again));
        let pin = self.pins.lock().unwrap().pop_front();
        Ok(Zeroizing::new(pin.ok_or(Error::Cancelled)?.to_string()))
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, socket, version] = &args[..] else {
        panic!("usage: keycard SOCKET VERSION");
    };
    let applet4 = version.starts_with('4');
    let net = Network::Bitcoin;
    let secp = Secp256k1::new();
    let card = Emulator(socket.into());
    let maker = SecretKey::from_slice(&[0x11; 32]).unwrap();
    let makers = vec![PublicKey::from_secret_key(&secp, &maker)];
    let k = Keycard::with(card.clone(), makers.clone()).accept_version_3(|| true);
    let what = || identify(&mut *card.connect().unwrap()).unwrap();
    let fails = |r: Result<(), Error>, why: &str| {
        let e = r.unwrap_err().to_string();
        assert!(e.contains(why), "{e}");
        println!("  refused: {e}");
    };
    let one = [(ScriptType::P2wpkh, 0)];
    let read = |k: &Keycard<Emulator>, u: &User| k.accounts(net, &one, u).map(|_| ());

    println!("== a card fresh from its maker");
    certify(&card, &maker);
    println!("  {}", what());
    fails(read(&k, &User::new(&[])), "not set up yet");
    set_up(&card, &makers[0], PIN, SECOND);
    println!("  {}", what());
    fails(read(&k, &User::new(&[])), "no key yet");
    let words = master(WORDS, net);
    let fp = words.fingerprint(&secp);
    let seed = bip39::Mnemonic::parse(WORDS).unwrap().to_seed("");
    load(&card, &makers[0], PIN, &seed);
    let short = &version[..3];
    assert_eq!(what(), format!("Keycard (applet {short}), with a key"));
    assert!(k.present());

    println!("== a card of another maker");
    let real = PublicKey::from_slice(&gallium_hw_keycard::card::MAKER).unwrap();
    let other = Keycard::with(card.clone(), vec![words.to_keypair(&secp).public_key()])
        .accept_version_3(|| true);
    fails(read(&other, &User::new(&[])), "not a genuine");
    fails(
        read(
            &Keycard::with(card.clone(), vec![real]).accept_version_3(|| true),
            &User::new(&[]),
        ),
        "not a genuine",
    );

    println!("== accounts, after a PIN too short and a wrong one");
    let user = User::new(&["12345", "000000", PIN]);
    let every = ScriptType::ALL.map(|t| (t, 1));
    let accounts = k.accounts(net, &every, &user).unwrap();
    let first = applet4.then_some(3);
    assert_eq!(
        *user.asked.lock().unwrap(),
        [(first, false), (first, true), (Some(2), true)]
    );
    assert_eq!(accounts.len(), if applet4 { 4 } else { 3 });
    for a in &accounts {
        let expected = Xpub::from_priv(&secp, &words.derive_priv(&secp, &a.key.path).unwrap());
        assert_eq!((a.key.xpub, a.key.fingerprint), (expected, fp));
        println!("  {} {}", a.key.path, a.key.xpub);
    }

    println!("== the wallet of another card");
    let user = User {
        wallet: Some(Fingerprint::from([1, 2, 3, 4])),
        ..User::new(&[PIN])
    };
    fails(read(&k, &user), "another wallet");

    println!("== the signing test new wallets go through");
    let wanted: Vec<_> = accounts.iter().map(|a| (a.script_type, 0)).collect();
    gallium_hw::testing::signing_test(&k, net, &wanted, &User::new(&[PIN; 8]));

    println!("== multisig, finished with another key");
    for st in ScriptType::MULTI {
        let path = gallium_core::multisig::device_path(k.id(), 0, 0, st).unwrap();
        let key = k.key(net, &path, &User::new(&[PIN])).unwrap();
        let policy = policy_with(key, net, st);
        let ms = Multisig {
            name: "Vault",
            policy: &policy,
        };
        let mut p = psbt(&policy, net);
        k.sign_multisig(&mut p, net, ms, &User::new(&[PIN]))
            .unwrap();
        assert!(cosign(&mut p, OTHERS[0], net), "final");
        // The second PIN's wallet has the same fingerprint, not the keys.
        let before = psbt(&policy, net);
        let mut p = before.clone();
        let r = k.sign_multisig(&mut p, net, ms, &User::new(&[SECOND]));
        fails(r, "another PIN");
        assert_eq!(p, before);
        // One of its inputs asks for a signature over less than all of it.
        let mut p = before.clone();
        p.inputs[1].sighash_type = Some(bitcoin::EcdsaSighashType::None.into());
        fails(k.sign(&mut p, net, &User::new(&[PIN])), "only part");
    }

    println!("== the second PIN's accounts are others");
    let decoy = k.accounts(net, &one, &User::new(&[SECOND])).unwrap();
    assert_eq!(decoy[0].key.fingerprint, fp);
    assert!(accounts.iter().all(|a| a.key.xpub != decoy[0].key.xpub));

    println!("== a message");
    let path: DerivationPath = "84'/0'/0'/0/3".parse().unwrap();
    let sign = |path: &DerivationPath| {
        k.sign_message(net, ScriptType::P2wpkh, path, b"hello", &User::new(&[PIN]))
    };
    let (id, sig) = sign(&path).unwrap();
    let digest = bitcoin::sign_message::signed_msg_hash("hello").to_byte_array();
    let id = ecdsa::RecoveryId::from_i32(id.into()).unwrap();
    let sig = ecdsa::RecoverableSignature::from_compact(&sig, id).unwrap();
    let key = secp.recover_ecdsa(&Message::from_digest(digest), &sig);
    let expected = words.derive_priv(&secp, &path).unwrap();
    assert_eq!(key.unwrap(), expected.to_keypair(&secp).public_key());

    println!("== ten steps, and eleven");
    let deep = |n| DerivationPath::from(vec![0u32.into(); n]);
    sign(&deep(10)).unwrap();
    fails(sign(&deep(11)).map(|_| ()), "at most 10 steps");

    if !applet4 {
        println!("== taproot");
        let mut p = taproot_psbt(&words, net);
        fails(k.sign(&mut p, net, &User::new(&[PIN])), "applet 4.0");
    }

    println!("== more sessions than the card has places for pairings");
    for _ in 0..101 {
        read(&k, &User::new(&[PIN])).unwrap();
    }

    println!("== three wrong PINs block it");
    let user = User::new(&["000000"; 4]);
    fails(read(&k, &user), "blocked");
    assert_eq!(user.asked.lock().unwrap().len(), 3);
    fails(read(&k, &User::new(&[PIN])), "blocked");

    println!("all passed");
}

/// A taproot coin of the wallet `m`, spent.
fn taproot_psbt(m: &bitcoin::bip32::Xpriv, net: Network) -> Psbt {
    use gallium_core::types::Chain;
    let secp = Secp256k1::new();
    let path = gallium_hw::account_path(ScriptType::P2tr, net, 0);
    let xpub = Xpub::from_priv(&secp, &m.derive_priv(&secp, &path).unwrap());
    let mut w = gallium_core::wallet::Wallet::watch_only("t", Chain::Mainnet);
    w.add_account_xpub("t", xpub, path, m.fingerprint(&secp), ScriptType::P2tr);
    w.recompute();
    let proofs = gallium_hw::proof::Proof::all(&w, None, true).unwrap();
    proofs[0].psbt.clone()
}
