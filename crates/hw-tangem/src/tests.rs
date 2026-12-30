//! The driver against the mock card ([`crate::mock`]).

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use bitcoin::bip32::{Fingerprint, Xpriv, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Network, Psbt};
use gallium_core::multisig::device_path;
use gallium_core::types::{Chain, ScriptType};
use gallium_core::wallet::Wallet;
use gallium_hw::proof::Proof;
use gallium_hw::{Ask, Driver, Error, Multisig, Prompt, Ui, testing};
use zeroize::Zeroizing;

use crate::Tangem;
use crate::mock::{Mock, Rack, Shared, hash, path};

const WORDS: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const NET: Network = Network::Bitcoin;
const READ: u8 = 0xF2;
const SIGN: u8 = 0xFB;
const SINGLE: [(ScriptType, u32); 3] = [
    (ScriptType::P2wpkh, 0),
    (ScriptType::P2shP2wpkh, 0),
    (ScriptType::P2pkh, 1),
];

/// Types the codes given, writes down what it is shown.
#[derive(Default)]
struct User {
    types: Mutex<VecDeque<&'static str>>,
    asked: Mutex<Vec<Ask>>,
    prompts: Mutex<Vec<Prompt>>,
    /// Gives up at this many prompts of a delay.
    impatient: Option<usize>,
    delays: AtomicUsize,
    wallet: Option<Fingerprint>,
}

impl User {
    fn typing(codes: &[&'static str]) -> User {
        User {
            types: Mutex::new(codes.iter().copied().collect()),
            ..User::default()
        }
    }

    fn asked(&self) -> Vec<Ask> {
        self.asked.lock().unwrap().clone()
    }

    fn prompts(&self) -> Vec<Prompt> {
        self.prompts.lock().unwrap().clone()
    }
}

impl Ui for User {
    fn prompt(&self, p: Prompt) {
        if matches!(p, Prompt::Delay(_)) {
            self.delays.fetch_add(1, Ordering::Relaxed);
        }
        self.prompts.lock().unwrap().push(p);
    }

    fn cancelled(&self) -> bool {
        self.impatient
            .is_some_and(|n| self.delays.load(Ordering::Relaxed) >= n)
    }

    fn wallet(&self) -> Option<Fingerprint> {
        self.wallet
    }

    fn ask(&self, what: Ask) -> Result<Zeroizing<String>, Error> {
        self.asked.lock().unwrap().push(what);
        let code = self.types.lock().unwrap().pop_front();
        code.map(|c| Zeroizing::new(c.into()))
            .ok_or(Error::Cancelled)
    }
}

fn rack(m: Mock) -> (Tangem<Rack>, Shared) {
    let card = Shared::new(m);
    let rack = Rack {
        card: card.clone(),
        stranger: false,
    };
    (Tangem::with(rack), card)
}

fn mock() -> Mock {
    Mock::new(WORDS)
}

fn master(net: Network) -> Xpriv {
    testing::master(WORDS, net)
}

fn fingerprint() -> Fingerprint {
    master(NET).fingerprint(&Secp256k1::new())
}

fn xpub(net: Network, p: &str) -> Xpub {
    let secp = Secp256k1::new();
    Xpub::from_priv(&secp, &master(net).derive_priv(&secp, &path(p)).unwrap())
}

fn message(e: Error) -> String {
    match e {
        Error::Device(s) => s,
        e => panic!("{e:?}"),
    }
}

/// A PSBT spending a coin of each account in `SINGLE`, unsigned.
fn spend(t: &Tangem<Rack>, ui: &User) -> Proof {
    let mut w = Wallet::watch_only("Test", Chain::Mainnet);
    for a in t.accounts(NET, &SINGLE, ui).unwrap() {
        let k = a.key;
        w.add_account_xpub("account", k.xpub, k.path, k.fingerprint, a.script_type);
    }
    w.recompute();
    Proof::all(&w, None, true).unwrap().remove(0)
}

/// `p` with its first input `n` times over: one key, `n` hashes.
fn repeat(p: &Psbt, n: usize) -> Psbt {
    let mut out = p.clone();
    let (txin, pin) = (p.unsigned_tx.input[0].clone(), p.inputs[0].clone());
    out.unsigned_tx.input = vec![txin; n];
    for (i, t) in out.unsigned_tx.input.iter_mut().enumerate() {
        t.sequence = bitcoin::Sequence(i as u32);
    }
    out.inputs = vec![pin; n];
    out
}

/// Nothing the owner typed is on the air, nor its hash, and each command
/// that carried it was in the strongest encryption.
fn assert_hidden(card: &Shared, codes: &[&str]) {
    let m = card.get();
    for code in codes {
        for secret in [code.as_bytes(), &hash(code)] {
            for apdu in &m.air {
                assert!(!apdu.windows(secret.len()).any(|w| w == secret));
            }
            for (_, encryption, data) in &m.taken {
                let has = data.windows(secret.len()).any(|w| w == secret);
                assert!(!has || *encryption == 2);
            }
        }
    }
}

#[test]
fn accounts_as_bip32_gives_them() {
    for net in [Network::Bitcoin, Network::Testnet] {
        let (t, card) = rack(mock());
        let ui = User::default();
        let mut wanted = SINGLE.to_vec();
        wanted.push((ScriptType::P2tr, 0));
        let got = t.accounts(net, &wanted, &ui).unwrap();
        assert_eq!(got.len(), 3, "no taproot");
        for (a, (st, n)) in got.iter().zip(SINGLE) {
            assert_eq!((a.script_type, a.number()), (st, n));
            assert_eq!(a.key.fingerprint, fingerprint());
            assert_eq!(a.key.path, gallium_hw::account_path(st, net, n));
            assert_eq!(a.key.xpub, xpub(net, &a.key.path.to_string()));
        }
        assert!(ui.asked().is_empty());
        assert_eq!(ui.prompts()[..2], [Prompt::Tap, Prompt::Working]);
        // The card; its 20 places by eights; each key and its parent.
        assert_eq!(card.get().count(READ), 1 + 3 + 6);
        assert!(card.get().taken.iter().all(|t| t.1 == 0));
    }
}

/// READ as the SDK's own test has it (the default access code's hash), and
/// the mode after it.
#[test]
fn first_command_on_the_air() {
    let (t, card) = rack(mock());
    t.accounts(NET, &[], &User::default()).unwrap();
    let mut read = vec![0x00, 0xF2, 0, 0, 0, 0, 37, 0x10, 32];
    read.extend([
        0x91, 0xB4, 0xD1, 0x42, 0x82, 0x3F, 0x7D, 0x20, 0xC5, 0xF0, 0x8D, 0xF6, 0x91, 0x22, 0xDE,
        0x43, 0xF3, 0x5F, 0x05, 0x7A, 0x98, 0x8D, 0x96, 0x19, 0xF6, 0xD3, 0x13, 0x84, 0x85, 0xC9,
        0xA2, 0x03,
    ]);
    read.extend([0x23, 1, 1]);
    assert_eq!(card.get().air[1], read);
}

#[test]
fn other_cards_passed_over() {
    let card = Shared::new(mock());
    let t = Tangem::with(Rack {
        card,
        stranger: true,
    });
    let ui = User::default();
    t.accounts(NET, &SINGLE, &ui).unwrap();
    assert!(matches!(&ui.prompts()[1], Prompt::WrongCard(w) if w == "not a Tangem card"));
    // Of the two only the card is named, not the security key.
    let named = |p: &&Prompt| matches!(p, Prompt::WrongCard(_));
    assert_eq!(ui.prompts().iter().filter(named).count(), 1);
    assert!(!t.present());
    assert!(rack(mock()).0.present());
}

#[test]
fn cards_that_cannot_be_used() {
    let refused = |change: fn(&mut Mock)| {
        let mut m = mock();
        m.access_code = "secret".into();
        change(&mut m);
        let (t, _) = rack(m);
        let ui = User::typing(&["secret"]);
        let e = message(t.accounts(NET, &SINGLE, &ui).unwrap_err());
        (e, ui.asked().len())
    };
    let (e, asked) = refused(|m| m.firmware = "4.12r");
    assert!(e.contains("firmware 4.12r cannot derive keys"), "{e}");
    assert_eq!(asked, 0, "told before a code is asked");
    let (e, asked) = refused(|m| m.settings &= !0x20_0000);
    assert!(e.contains("made without deriving keys"), "{e}");
    assert_eq!(asked, 0);
    let (e, _) = refused(|m| m.slots[0].status = 1);
    assert!(e.contains("make one in Tangem's app first"), "{e}");
}

/// Newer firmware than the SDK knows is taken like the newest it does; a
/// curve or a wallet's status it does not know is no obstacle.
#[test]
fn newer_firmware() {
    let mut m = mock();
    m.firmware = "9.1.2x";
    m.slots[1].curve = "some_new_curve";
    m.slots[2].status = 0x55;
    let (t, _) = rack(m);
    assert_eq!(t.accounts(NET, &SINGLE, &User::default()).unwrap().len(), 3);
}

/// The first wallet on secp256k1 that derives, wherever it is.
#[test]
fn which_wallet() {
    let mut m = mock();
    m.slots.swap(0, 11);
    m.slots[3].curve = "secp256k1"; // Without a chain code.
    let (t, _) = rack(m);
    let a = t.accounts(NET, &SINGLE, &User::default()).unwrap();
    assert_eq!(a[0].key.fingerprint, fingerprint());
    // The signer wants another one.
    let ui = User {
        wallet: Some(Fingerprint::from([1, 2, 3, 4])),
        ..User::default()
    };
    let e = message(t.accounts(NET, &SINGLE, &ui).unwrap_err());
    assert!(
        e.contains("another wallet") && e.contains("01020304"),
        "{e}"
    );
}

#[test]
fn access_code() {
    let mut m = mock();
    m.access_code = "pässword".into();
    let (t, card) = rack(m);
    // Empty, the default and one refused before: none troubles the card.
    let ui = User::typing(&["", "000000", "wrong", "wrong", "pässword"]);
    t.accounts(NET, &SINGLE, &ui).unwrap();
    let again = |again| Ask::AccessCode { again };
    assert_eq!(
        ui.asked(),
        [
            again(false),
            again(true),
            again(true),
            again(true),
            again(true)
        ]
    );
    assert_hidden(&card, &["wrong", "pässword"]);
    let m = card.get();
    let opened = m.air.iter().filter(|a| a[1] == 0xFF).count();
    assert_eq!(opened, 2, "one session for each code tried");
    // Only the first READ was in the clear, with the default code.
    assert_eq!(m.taken.iter().filter(|t| t.1 == 0).count(), 1);
    drop(m);
    let ui = User::typing(&["wrong"]);
    assert_eq!(t.accounts(NET, &SINGLE, &ui).unwrap_err(), Error::Cancelled);
}

/// Cards that say nothing without the code, by either refusal.
#[test]
fn access_code_before_reading() {
    for sw in [0x6A86, 0x6AF1] {
        let mut m = mock();
        m.access_code = "right".into();
        m.locked_read = Some(sw);
        let (t, card) = rack(m);
        let ui = User::typing(&["wrong", "right"]);
        assert_eq!(t.accounts(NET, &SINGLE, &ui).unwrap().len(), 3);
        assert_eq!(ui.asked().len(), 2, "not asked again for the wallets");
        assert_hidden(&card, &["wrong", "right"]);
    }
}

/// The card's refusal of anything else right after the code points at it.
#[test]
fn access_code_refused_oddly() {
    let mut m = mock();
    m.access_code = "right".into();
    let mut n = 0;
    m.tamper = Some(Box::new(move |_, sw, out| {
        n += 1;
        // The list of wallets, the first command with the code.
        if n == 2 {
            (*sw, *out) = (0x6985, Vec::new());
        }
    }));
    let (t, _) = rack(m);
    let e = message(
        t.accounts(NET, &SINGLE, &User::typing(&["right"]))
            .unwrap_err(),
    );
    assert!(e.contains("it may be wrong") && e.contains("6985"), "{e}");
}

/// The card's wish for encryption is met, with and without codes.
#[test]
fn encryption_at_each_level() {
    for level in 0..=2 {
        let mut m = mock();
        m.encryption = level;
        let (t, card) = rack(m);
        let ui = User::default();
        let p = spend(&t, &ui);
        let mut signed = p.psbt.clone();
        t.sign(&mut signed, NET, &ui).unwrap();
        p.check(&signed).unwrap();
        assert!(card.get().taken.iter().all(|t| t.1 == level));
        // With a code of the owner's it is the strongest at any level.
        card.get().access_code = "code".into();
        t.accounts(NET, &SINGLE, &User::typing(&["code"])).unwrap();
        assert_hidden(&card, &["code"]);
        assert_eq!(card.get().taken.last().unwrap().1, 2);
    }
    let mut m = mock();
    m.encryption = 3;
    let e = rack(m).0.accounts(NET, &SINGLE, &User::default());
    assert!(message(e.unwrap_err()).contains("6982"));
}

#[test]
fn passcode() {
    for bad in [0x6AF2, 0x6A86] {
        for access_code in ["000000", "door"] {
            let mut m = mock();
            m.passcode = "pen".into();
            m.bad_passcode = bad;
            m.access_code = access_code.into();
            let (t, card) = rack(m);
            let own = access_code != "000000";
            let typing = |rest: &[&'static str]| {
                let mut all = if own { vec!["door"] } else { vec![] };
                all.extend(rest);
                User::typing(&all)
            };
            let p = spend(&t, &typing(&[]));
            card.get().taken.clear();
            let ui = typing(&["", "000", "pencil", "pen"]);
            let mut signed = p.psbt.clone();
            t.sign(&mut signed, NET, &ui).unwrap();
            p.check(&signed).unwrap();
            let asked = ui.asked();
            let passcodes: Vec<Ask> = asked[usize::from(own)..].to_vec();
            assert_eq!(passcodes[0], Ask::Passcode { again: false });
            assert_eq!(passcodes[1..], [Ask::Passcode { again: true }; 3]);
            // The wrong one once, then each of the three keys.
            assert_eq!(card.get().count(SIGN), 1 + 3);
            assert_hidden(&card, &["pencil", "pen", "door"]);
            // Given up: nothing signed.
            let mut unsigned = p.psbt.clone();
            let e = t.sign(&mut unsigned, NET, &typing(&["pencil"]));
            assert_eq!(e.unwrap_err(), Error::Cancelled);
            assert_eq!(unsigned, p.psbt);
        }
    }
}

/// "Bad parameters" where the card says no passcode is set is just that.
#[test]
fn no_passcode_to_ask_for() {
    let (t, card) = rack(mock());
    let ui = User::default();
    let p = spend(&t, &ui);
    card.get().tamper = Some(Box::new(|ins, sw, out| {
        if ins == SIGN {
            (*sw, *out) = (0x6A86, Vec::new());
        }
    }));
    let e = message(t.sign(&mut p.psbt.clone(), NET, &ui).unwrap_err());
    assert!(e.contains("6A86"), "{e}");
    assert!(ui.asked().is_empty());
}

#[test]
fn security_delay() {
    for level in 0..=2 {
        let mut m = mock();
        m.encryption = level;
        let (t, card) = rack(m);
        let p = spend(&t, &User::default());
        let wait = [1500u16, 1450, 1401, 1400, 100, 1, 0];
        card.get().delays = wait.into();
        let ui = User::default();
        let mut signed = p.psbt.clone();
        t.sign(&mut signed, NET, &ui).unwrap();
        p.check(&signed).unwrap();
        // Rounded up, each second once, then back to work.
        let d = Prompt::Delay;
        assert_eq!(
            ui.prompts()[2..],
            [d(15), d(14), d(1), d(0), Prompt::Working]
        );
        // Given up half way.
        card.get().delays = wait.into();
        let ui = User {
            impatient: Some(2),
            ..User::default()
        };
        let mut unsigned = p.psbt.clone();
        let e = t.sign(&mut unsigned, NET, &ui).unwrap_err();
        assert_eq!(e, Error::Cancelled);
        assert_eq!(unsigned, p.psbt);
    }
}

#[test]
fn signs_and_verifies() {
    let (t, card) = rack(mock());
    let ui = User::default();
    let p = spend(&t, &ui);
    let mut signed = p.psbt.clone();
    card.get().taken.clear();
    t.sign(&mut signed, NET, &ui).unwrap();
    p.check(&signed).unwrap();
    assert_eq!(card.get().count(SIGN), 3);
    for pin in &signed.inputs {
        let mut low = pin.partial_sigs.values().next().unwrap().signature;
        let before = low;
        low.normalize_s();
        assert_eq!(low, before, "low S");
    }
    // Each input its own key, but for these: ten hashes to a command.
    for (n, commands) in [(1, 1), (10, 1), (11, 2), (25, 3)] {
        let mut many = repeat(&p.psbt, n);
        card.get().taken.clear();
        t.sign(&mut many, NET, &ui).unwrap();
        assert!(many.inputs.iter().all(|i| i.partial_sigs.len() == 1));
        gallium_hw::check_signatures(&many).unwrap();
        assert_eq!(card.get().count(SIGN), commands);
    }
}

#[test]
fn refuses_to_sign() {
    let (t, card) = rack(mock());
    let ui = User::default();
    let p = spend(&t, &ui).psbt;
    card.get().taken.clear();
    let refused = |change: &dyn Fn(&mut Psbt)| {
        let mut psbt = p.clone();
        change(&mut psbt);
        let before = psbt.clone();
        let e = message(t.sign(&mut psbt, NET, &ui).unwrap_err());
        assert_eq!(psbt, before, "untouched");
        assert_eq!(card.get().count(SIGN), 0);
        e
    };
    let origin = |psbt: &mut Psbt, change: &dyn Fn(&mut Fingerprint, &mut String)| {
        for (fp, at) in psbt.inputs[1].bip32_derivation.values_mut() {
            let mut s = at.to_string();
            change(fp, &mut s);
            *at = path(&s);
        }
    };
    // Another wallet's fingerprint everywhere.
    let e = refused(&|psbt| {
        for pin in &mut psbt.inputs {
            for (fp, _) in pin.bip32_derivation.values_mut() {
                *fp = Fingerprint::default();
            }
        }
    });
    assert!(e.contains("none of the transaction's keys"), "{e}");
    // The right fingerprint, another key.
    let e = refused(&|psbt| origin(psbt, &|_, at| *at = "49'/0'/0'/0/9".into()));
    assert!(e.contains("input 1: the card's key at"), "{e}");
    // Too deep for the card.
    let e = refused(&|psbt| origin(psbt, &|_, at| at.push_str("/0")));
    assert!(e.contains("5 steps deep, and this path has 6"), "{e}");
    let e = refused(&|psbt| {
        psbt.inputs[1].sighash_type = Some(bitcoin::EcdsaSighashType::Single.into());
    });
    assert!(e.contains("only part of the transaction"), "{e}");
}

/// Replies that lie: nothing reaches the PSBT.
#[test]
fn lying_cards() {
    let (t, card) = rack(mock());
    let ui = User::default();
    let p = spend(&t, &ui).psbt;
    type Change = fn(u8, &mut u16, &mut Vec<u8>);
    let lies: [(&str, Change); 5] = [
        ("does not verify", |ins, _, out| {
            if ins == SIGN {
                out[20] ^= 1;
            }
        }),
        ("another card", |ins, _, out| {
            if ins == SIGN {
                out[4] ^= 1;
            }
        }),
        ("cut short", |ins, _, out| {
            if ins == SIGN {
                out.pop();
            }
        }),
        ("not one signature for each hash", |ins, _, out| {
            if ins == SIGN {
                // Half a signature, properly wrapped.
                *out = [&out[..10], &[0x61, 32], &out[12..44]].concat();
            }
        }),
        ("empty", |ins, _, out| {
            if ins == SIGN {
                out.clear();
            }
        }),
    ];
    for (says, lie) in lies {
        card.get().tamper = Some(Box::new(lie));
        let mut psbt = p.clone();
        let e = message(t.sign(&mut psbt, NET, &ui).unwrap_err());
        assert!(e.contains(says), "{e}");
        assert_eq!(psbt, p);
    }
    // Only the last of three signatures is bad.
    let mut n = 0;
    card.get().tamper = Some(Box::new(move |ins, _, out| {
        if ins == SIGN {
            n += 1;
            if n == 3 {
                out[70] ^= 1;
            }
        }
    }));
    let mut psbt = p.clone();
    t.sign(&mut psbt, NET, &ui).unwrap_err();
    assert_eq!(psbt, p, "two good signatures are not enough");
}

#[test]
fn taken_off_the_reader() {
    let (t, card) = rack(mock());
    let p = spend(&t, &User::default()).psbt;
    // While it is first read: waited for again.
    card.get().leaves_after = Some(1);
    t.accounts(NET, &SINGLE, &User::default()).unwrap();
    // Later: the work is over.
    for n in [2, 6, 9] {
        card.get().leaves_after = Some(n);
        let e = message(t.sign(&mut p.clone(), NET, &User::default()).unwrap_err());
        assert!(e.contains("hold it there"), "{e}");
    }
}

#[test]
fn multisig_of_both_kinds() {
    let (t, card) = rack(mock());
    let ui = User::default();
    for st in ScriptType::MULTI {
        let p = device_path(crate::ID, 0, 0, st).unwrap();
        let key = t.key(NET, &p, &ui).unwrap();
        assert_eq!(key.fingerprint, fingerprint());
        assert_eq!(key.xpub, xpub(NET, &p.to_string()));
        let policy = testing::policy_with(key, NET, st);
        let mut psbt = testing::psbt(&policy, NET);
        let ms = Multisig {
            name: "Test",
            policy: &policy,
        };
        t.sign_multisig(&mut psbt, NET, ms, &ui).unwrap();
        assert!(psbt.inputs.iter().all(|i| i.partial_sigs.len() == 1));
        assert!(testing::cosign(&mut psbt, testing::OTHERS[0], NET));
    }
    // BIP48's keys are out of the card's reach, two steps below.
    let e = message(t.key(NET, &path("48'/0'/0'/2'"), &ui).unwrap_err());
    assert!(e.contains("48'/0'/0'/2'/0/0") && e.contains("6"), "{e}");
    for bad in ["m", "48'/0/0'", "87'/0'/0"] {
        let e = message(t.key(NET, &path(bad), &ui).unwrap_err());
        assert!(e.contains("not a hardened path"), "{e}");
    }
    // Keys below that do not follow from the xpub: the chain code, last in
    // the reply (the lists of wallets are longer), is another.
    card.get().tamper = Some(Box::new(|ins, _, out| {
        if ins == READ
            && out.len() < 200
            && let Some(last) = out.last_mut()
        {
            *last ^= 1;
        }
    }));
    let e = message(t.key(NET, &path("87'/0'/0'"), &ui).unwrap_err());
    assert!(e.contains("cannot be a multisig key"), "{e}");
}

/// The test every new wallet goes through in Gallium.
#[test]
fn signing_test() {
    for net in [Network::Bitcoin, Network::Testnet] {
        let (t, _) = rack(mock());
        testing::signing_test(&t, net, &SINGLE, &User::default());
    }
}

#[test]
fn messages() {
    let (t, _) = rack(mock());
    let ui = User::default();
    let p = path("84'/0'/0'/0/3");
    for text in ["Hello", "", "Grüße, 世界", "a", "b", "c"] {
        let (id, sig) = t
            .sign_message(NET, ScriptType::P2wpkh, &p, text.as_bytes(), &ui)
            .unwrap();
        let digest = bitcoin::sign_message::signed_msg_hash(text);
        let digest = bitcoin::secp256k1::Message::from_digest(digest.to_byte_array());
        let id = bitcoin::secp256k1::ecdsa::RecoveryId::from_i32(id.into()).unwrap();
        let sig = bitcoin::secp256k1::ecdsa::RecoverableSignature::from_compact(&sig, id).unwrap();
        let key = Secp256k1::new().recover_ecdsa(&digest, &sig).unwrap();
        assert_eq!(key, xpub(NET, "84'/0'/0'/0/3").public_key);
    }
    let e = t.sign_message(NET, ScriptType::P2wpkh, &p, &[0xFF], &ui);
    assert!(message(e.unwrap_err()).contains("not text"));
}

#[test]
fn no_screen() {
    let (t, _) = rack(mock());
    assert!(t.blind());
    let ui = User::default();
    let e = t.show_address(NET, ScriptType::P2wpkh, &path("84'/0'/0'/0/0"), &ui);
    assert!(message(e.unwrap_err()).contains("no screen"));
}

fn inspect(m: Mock, codes: &[&'static str]) -> (Vec<String>, Shared) {
    let mut card = Shared::new(m);
    let mut codes = codes.iter();
    let lines = crate::card::inspect(&mut card, &mut || {
        codes.next().map(|c| Zeroizing::new((*c).into()))
    })
    .unwrap();
    for l in &lines {
        assert!(
            l.len() <= 200 && l.chars().all(|c| (' '..='~').contains(&c)),
            "{l}"
        );
    }
    assert!(card.get().taken.iter().all(|t| t.0 == READ), "only reads");
    (lines, card)
}

#[test]
fn identified() {
    use crate::card::identify;
    let mut card = Shared::new(mock());
    assert_eq!(
        identify(&mut card).unwrap(),
        "Tangem card EEEEEEEEEEEEEEEE, firmware 6.33r, issuer TEST ISSUER, room for 20 wallets, access code not set"
    );
    card.get().access_code = "x".into();
    assert!(identify(&mut card).unwrap().ends_with("access code set"));
    card.get().locked_read = Some(0x6AF1);
    assert!(identify(&mut card).unwrap().contains("access code is set"));
    let mut m = mock();
    m.tamper = Some(Box::new(|_, _, out| out.truncate(5)));
    assert!(identify(&mut Shared::new(m)).unwrap().contains("cut short"));
    assert_eq!(identify(&mut crate::mock::Stranger(0x6A82)), None);
    assert_eq!(
        crate::card::inspect(&mut crate::mock::Stranger(0x6D00), &mut || None),
        None
    );
}

#[test]
fn inspected() {
    let has = |lines: &[String], s: &str| {
        assert!(lines.iter().any(|l| l.contains(s)), "{s}: {lines:#?}");
    };
    let (lines, _) = inspect(mock(), &[]);
    has(&lines, "Security delay: 15.00 seconds");
    has(&lines, "Encryption it takes: strong, fast, none");
    has(&lines, "Passcode: not set");
    has(&lines, "Derives keys (BIP32): yes");
    let fp = fingerprint();
    has(
        &lines,
        &format!("Wallet 0: secp256k1, made on the card, backed up, master fingerprint {fp}"),
    );
    has(&lines, "Wallet 4: bip0340");
    has(
        &lines,
        &format!("[{fp}/84'/0'/0']{}", xpub(NET, "84'/0'/0'")),
    );
    let derives = |yes: &str| {
        lines
            .iter()
            .filter(|l| l.starts_with("Derives m/") && l.ends_with(yes))
            .count()
    };
    assert_eq!((derives(": yes"), derives(": no")), (7, 5));

    // With an access code: only what needs none, until it is typed.
    let locked = || {
        let mut m = mock();
        m.access_code = "code".into();
        m.passcode = "pass".into();
        m
    };
    let (lines, _) = inspect(locked(), &[]);
    has(&lines, "Passcode: set");
    has(&lines, "not read without the access code");
    assert!(!lines.iter().any(|l| l.starts_with("Wallet")));
    let (lines, card) = inspect(locked(), &["", "wrong", "code"]);
    has(&lines, &fp.to_string());
    assert_hidden(&card, &["wrong", "code"]);
    let mut m = locked();
    m.locked_read = Some(0x6A86);
    let (lines, _) = inspect(m, &["code"]);
    has(&lines, "firmware 6.33r");
    has(&lines, &fp.to_string());

    // An old one, and one with nothing on it.
    let mut m = mock();
    m.firmware = "2.30r";
    let (lines, _) = inspect(m, &[]);
    has(&lines, "Cannot be a wallet here");
    has(&lines, "Passcode: its firmware does not say");
    let mut m = mock();
    m.slots.iter_mut().for_each(|s| s.status = 1);
    let (lines, _) = inspect(m, &[]);
    has(&lines, "No wallets");
}

/// Replies cut and changed at every place: errors or answers, no panic,
/// and never a signature that is not good.
#[test]
fn damaged_replies() {
    let (t, card) = rack(mock());
    let ui = User::default();
    let p = spend(&t, &ui).psbt;
    // The replies of one signing, and how long each is.
    let sizes = std::sync::Arc::new(Mutex::new(Vec::new()));
    let seen = sizes.clone();
    card.get().tamper = Some(Box::new(move |_, _, out| {
        seen.lock().unwrap().push(out.len())
    }));
    t.sign(&mut p.clone(), NET, &ui).unwrap();
    let sizes = sizes.lock().unwrap().clone();
    for (reply, size) in sizes.iter().enumerate() {
        for at in (0..*size).step_by(1 + size / 40) {
            for change in 0..3 {
                let mut n = 0;
                card.get().tamper = Some(Box::new(move |_, _, out| {
                    if n == reply {
                        match change {
                            0 => out.truncate(at),
                            1 => out[at] ^= 0x01,
                            _ => out[at] = 0xFF,
                        }
                    }
                    n += 1;
                }));
                let mut psbt = p.clone();
                match t.sign(&mut psbt, NET, &User::typing(&["a", "b"])) {
                    Ok(()) => gallium_hw::check_signatures(&psbt).unwrap(),
                    Err(_) => assert_eq!(psbt, p),
                }
            }
        }
    }
}
