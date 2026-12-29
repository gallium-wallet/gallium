use bitcoin::bip32::{DerivationPath, Xpub};
use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::{Amount, Network};
use gallium_core::types::ScriptType;
use gallium_hw::testing::{OTHERS, cosign, master, policy_with, psbt};
use gallium_hw::{Driver, Error, Multisig, Prompt, Ui};

use crate::link::{Reply, Stream, session_key};
use crate::mock::{Cable, Mock};
use crate::{Coldcard, message_problem};

const WORDS: &str = "all all all all all all all all all all all all";
const NET: Network = Network::Bitcoin;

struct User;

impl Ui for User {
    fn prompt(&self, _: Prompt) {}
    fn cancelled(&self) -> bool {
        false
    }
}

fn coldcard() -> (Cable, Coldcard<Cable>) {
    let c = Cable::new(Mock::new(master(WORDS, NET)));
    (c.clone(), Coldcard::with(c))
}

fn fails<T: std::fmt::Debug>(r: Result<T, Error>, why: &str) {
    let e = r.unwrap_err().to_string();
    assert!(e.contains(why), "{e}");
}

const ONE: [(ScriptType, u32); 1] = [(ScriptType::P2wpkh, 0)];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The first block is AES-256's of zeros under a key of zeros, known from
/// the GCM specification's test case 13 (its hash key); the stream goes on
/// from one call to the next.
#[test]
fn stream() {
    let key = [0u8; 32];
    let mut whole = [0u8; 40];
    Stream::new(&key).apply(&mut whole);
    assert_eq!(whole[..16], hex("dc95c078a2408989ad48a21492842087"));
    let mut parts = [0u8; 40];
    let mut s = Stream::new(&key);
    let (a, b) = parts.split_at_mut(7);
    s.apply(a);
    s.apply(b);
    assert_eq!(parts, whole);
}

#[test]
fn both_sides_agree() {
    let secp = Secp256k1::new();
    let [a, b] = [1, 2].map(|n| SecretKey::from_slice(&[n; 32]).unwrap());
    let pk = |k| PublicKey::from_secret_key(&secp, k);
    assert_eq!(session_key(&a, &pk(&b)), session_key(&b, &pk(&a)));
    // The whole point, both coordinates.
    let point = pk(&b).mul_tweak(&secp, &a.into()).unwrap();
    let hash = sha256::Hash::hash(&point.serialize_uncompressed()[1..]);
    assert_eq!(*session_key(&a, &pk(&b)), hash.to_byte_array());
}

#[test]
fn replies() {
    assert_eq!(Reply::parse(b"okay"), Some(Reply::Okay));
    assert_eq!(Reply::parse(b"int1\x02\0\0\0"), Some(Reply::Number(2)));
    assert_eq!(
        Reply::parse(b"err_no\nway \xff"),
        Some(Reply::Failed("no way".into()))
    );
    for bad in [
        &b""[..],
        b"oka",
        b"okay!",
        b"int1\x02",
        b"what",
        b"asci\xff",
        b"smrx\xff\xff\xff\xff",
        b"strx\0\0\0\0",
        &[&b"mypb"[..], &[4; 72], b"one too many"].concat(),
    ] {
        assert_eq!(Reply::parse(bad), None, "{bad:?}");
    }
}

#[test]
fn signs_as_new_wallets_are_tested() {
    let (_, c) = coldcard();
    let wanted = ScriptType::ALL.map(|t| (t, 0));
    gallium_hw::testing::signing_test(&c, NET, &wanted, &User);
    let got = c.accounts(NET, &wanted, &User).unwrap();
    assert!(got.iter().all(|a| a.script_type != ScriptType::P2tr));
    assert_eq!(got.len(), 3);
}

#[test]
fn network_and_wallet() {
    let (cable, c) = coldcard();
    fails(c.accounts(Network::Testnet, &ONE, &User), "Testnet");
    fails(c.accounts(Network::Regtest, &ONE, &User), "Regtest");
    struct Another;
    impl Ui for Another {
        fn prompt(&self, _: Prompt) {}
        fn cancelled(&self) -> bool {
            false
        }
        fn wallet(&self) -> Option<bitcoin::bip32::Fingerprint> {
            Some([9; 4].into())
        }
    }
    fails(c.accounts(NET, &ONE, &Another), "another wallet");
    cable.device().master = None;
    fails(c.accounts(NET, &ONE, &User), "no wallet yet");
    cable.device().bound = true;
    fails(c.accounts(NET, &ONE, &User), "another program");
}

/// Someone in between, with a session of their own to each side, cannot
/// have the wallet's key sign the one to this computer.
#[test]
fn someone_in_between() {
    let (cable, c) = coldcard();
    cable.device().impostor = Some(SecretKey::from_slice(&[7; 32]).unwrap());
    fails(c.accounts(NET, &ONE, &User), "who it is");
    // Its own, consistent wallet passes only as that wallet.
    let (cable, c) = coldcard();
    cable.device().tamper = Some(Box::new(|cmd, r| {
        if cmd == b"mitm" {
            r[20] ^= 1;
        }
    }));
    fails(c.accounts(NET, &ONE, &User), "who it is");
}

#[test]
fn multisig() {
    let (cable, c) = coldcard();
    let secp = Secp256k1::new();
    for (n, st) in ScriptType::MULTI.into_iter().enumerate() {
        let path = gallium_core::multisig::device_path(c.id(), 0, 0, st).unwrap();
        let policy = policy_with(c.key(NET, &path, &User).unwrap(), NET, st);
        // Too long a name, with what would be a comment.
        let ms = Multisig {
            name: "Vault # with a long name",
            policy: &policy,
        };
        let before = psbt(&policy, NET);
        let mut p = before.clone();
        cable.device().approves = false;
        let r = c.sign_multisig(&mut p, NET, ms, &User);
        assert_eq!(r, Err(Error::Declined));
        assert_eq!((p, cable.device().kept.len()), (before.clone(), n));
        cable.device().approves = true;
        let mut p = before.clone();
        c.sign_multisig(&mut p, NET, ms, &User).unwrap();
        assert!(cosign(&mut p, OTHERS[0], NET));
        // The nested one, of the same keys' owners, under a name of its own.
        assert_eq!(cable.device().kept.len(), n + 1);
        let expected = policy.address(&secp, false, 3, NET).unwrap().to_string();
        let shown = c.show_multisig_address(NET, ms, false, 3, &User);
        assert_eq!(shown, Ok(expected));
        assert_eq!(cable.device().kept.len(), n + 1, "asked once only");
        let long = &cable.device().kept[n].name;
        assert!(
            long.starts_with("Vault _ with a ") && long.len() <= 20,
            "{long}"
        );
    }
    // One whose key says it is this wallet's and is not.
    let path: DerivationPath = "48'/0'/9'/2'".parse().unwrap();
    let mut key = c.key(NET, &path, &User).unwrap();
    key.path = "48'/0'/8'/2'".parse().unwrap();
    let policy = policy_with(key, NET, ScriptType::P2wshMulti);
    let ms = Multisig {
        name: "x",
        policy: &policy,
    };
    fails(
        c.sign_multisig(&mut psbt(&policy, NET), NET, ms, &User),
        "is not this Coldcard's",
    );
}

/// Nothing but good signatures for this very transaction comes back.
#[test]
fn a_coldcard_that_lies() {
    let (cable, c) = coldcard();
    let st = ScriptType::P2wshMulti;
    let path = gallium_core::multisig::device_path(c.id(), 0, 0, st).unwrap();
    let policy = policy_with(c.key(NET, &path, &User).unwrap(), NET, st);
    let ms = Multisig {
        name: "x",
        policy: &policy,
    };
    let before = psbt(&policy, NET);
    let try_with = |change: fn(&[u8; 4], &mut Vec<u8>), why: &str| {
        cable.device().tamper = Some(Box::new(change));
        let mut p = before.clone();
        fails(c.sign_multisig(&mut p, NET, ms, &User), why);
        assert_eq!(p, before);
        cable.device().tamper = None;
    };
    // The file and its hash do not go together.
    try_with(
        |cmd, r| {
            if cmd == b"dwld" {
                r[100] ^= 1;
            }
        },
        "damaged",
    );
    // Longer than any transaction.
    try_with(
        |cmd, r| {
            if cmd == b"stok" && r.starts_with(b"strx") {
                r[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
            }
        },
        "too long",
    );
    // Less in a block than asked for.
    try_with(
        |cmd, r| {
            if cmd == b"dwld" {
                r.truncate(4);
            }
        },
        "makes no sense",
    );
    // Never signed: what was sent, sent back.
    let mut p = before.clone();
    p.unsigned_tx.output[1].value = Amount::from_sat(8_000);
    fails(c.sign_multisig(&mut p, NET, ms, &User), "Network fee");
}

/// Reports lost, cut or in the clear end the call.
#[test]
fn a_bad_cable() {
    let changes: [fn(&mut Vec<u8>); 4] = [
        |r| r.clear(),
        |r| r.truncate(10),
        |r| r[0] &= !0x40,
        |r| r[0] = 0,
    ];
    for change in changes {
        let (cable, c) = coldcard();
        cable.device().air = Some(Box::new(change));
        c.accounts(NET, &ONE, &User).unwrap_err();
    }
}

#[test]
fn messages() {
    for good in ["ab", "a  b", "x~!", &"y".repeat(240)] {
        assert_eq!(message_problem(good.as_bytes()), None, "{good}");
    }
    for bad in [
        "",
        "a",
        " ab",
        "ab ",
        "a   b",
        "a\nb",
        "é!",
        &"y".repeat(241),
    ] {
        assert!(message_problem(bad.as_bytes()).is_some(), "{bad}");
    }
    let (cable, c) = coldcard();
    let path = "84'/0'/0'/0/0".parse().unwrap();
    let sign = |t, m: &str| c.sign_message(NET, t, &path, m.as_bytes(), &User);
    sign(ScriptType::P2wpkh, "hello").unwrap();
    fails(sign(ScriptType::P2tr, "hello"), "not");
    cable.device().taken.clear();
    fails(sign(ScriptType::P2wpkh, "two\nlines"), "one line");
    assert!(cable.device().taken.is_empty(), "never sent");
}

#[test]
fn deep_paths() {
    let (_, c) = coldcard();
    let deep = |n| DerivationPath::from(vec![0u32.into(); n]);
    let k = c.key(NET, &deep(12), &User).unwrap();
    let secp = Secp256k1::new();
    let own = master(WORDS, NET).derive_priv(&secp, &deep(12)).unwrap();
    assert_eq!(k.xpub, Xpub::from_priv(&secp, &own));
    fails(c.key(NET, &deep(13), &User), "at most 12 steps");
}
