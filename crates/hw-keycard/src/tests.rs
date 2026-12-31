//! The driver against the card in memory ([`crate::mock`]).

use std::collections::VecDeque;
use std::sync::Mutex;

use bitcoin::bip32::{DerivationPath, Fingerprint, Xpub};
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::{Network, Psbt};
use gallium_core::types::ScriptType;
use gallium_hw::testing::{OTHERS, master, policy_with, psbt};
use gallium_hw::{Ask, Driver, Error, Multisig, Prompt, Ui, Zeroizing};

use crate::mock::{Mock, Reader};
use crate::{Keycard, identify};

const NET: Network = Network::Bitcoin;
const WORDS: &str = "all all all all all all all all all all all all";
const PIN: &str = "123456";
const ONE: [(ScriptType, u32); 1] = [(ScriptType::P2wpkh, 0)];
/// An applet of each kind: pairings kept, pairings for a session, none.
const VERSIONS: [(u8, u8); 3] = [(3, 1), (3, 2), (4, 0)];

const VERIFY: u8 = 0x20;
const SIGN: u8 = 0xC0;
const EXPORT: u8 = 0xC2;

#[derive(Default)]
struct User {
    pins: Mutex<VecDeque<String>>,
    asked: Mutex<Vec<(Option<u8>, bool)>>,
    /// Whether each was asked with the warning of version 3.
    warned: Mutex<Vec<bool>>,
    prompts: Mutex<Vec<Prompt>>,
    wallet: Option<Fingerprint>,
}

fn user(pins: &[&str]) -> User {
    User {
        pins: Mutex::new(pins.iter().map(|p| p.to_string()).collect()),
        ..User::default()
    }
}

impl Ui for User {
    fn prompt(&self, p: Prompt) {
        self.prompts.lock().unwrap().push(p);
    }
    fn cancelled(&self) -> bool {
        false
    }
    fn wallet(&self) -> Option<Fingerprint> {
        self.wallet
    }
    fn ask(&self, what: Ask) -> Result<Zeroizing<String>, Error> {
        let Ask::Pin {
            left,
            again,
            unproven,
        } = what
        else {
            panic!("asked {what:?}");
        };
        self.asked.lock().unwrap().push((left, again));
        self.warned.lock().unwrap().push(unproven);
        let pin = self.pins.lock().unwrap().pop_front();
        Ok(Zeroizing::new(pin.ok_or(Error::Cancelled)?))
    }
}

fn maker() -> SecretKey {
    SecretKey::from_slice(&[0x11; 32]).unwrap()
}

fn with(version: (u8, u8), change: impl FnOnce(&mut Mock)) -> (Keycard<Reader>, Reader) {
    let mut m = Mock::new(version, WORDS, maker());
    change(&mut m);
    let r = Reader::new(m);
    let public = PublicKey::from_secret_key(&Secp256k1::new(), &maker());
    (
        Keycard::with(r.clone(), vec![public]).accept_version_3(|| true),
        r,
    )
}

fn error<T: std::fmt::Debug>(r: Result<T, Error>) -> String {
    r.unwrap_err().to_string()
}

fn read(k: &Keycard<Reader>, u: &User) -> Result<Xpub, Error> {
    Ok(k.accounts(NET, &ONE, u)?[0].key.xpub)
}

#[test]
fn accounts() {
    let secp = Secp256k1::new();
    let m = master(WORDS, NET);
    for version in VERSIONS {
        let (k, r) = with(version, |_| {});
        assert!(k.present());
        let u = user(&["1234567", "12345a", "000000", PIN]);
        let every = ScriptType::ALL.map(|t| (t, 2));
        let accounts = k.accounts(NET, &every, &u).unwrap();
        let known = (version.0 == 4).then_some(3);
        assert_eq!(
            *u.asked.lock().unwrap(),
            [
                (known, false),
                (known, true),
                (known, true),
                (Some(2), true)
            ]
        );
        assert_eq!(r.card().count(VERIFY), 2, "malformed PINs are not sent");
        assert_eq!(accounts.len(), if version.0 == 4 { 4 } else { 3 });
        for a in accounts {
            let expected = Xpub::from_priv(&secp, &m.derive_priv(&secp, &a.key.path).unwrap());
            assert_eq!(a.key.xpub, expected);
            assert_eq!(a.key.fingerprint, m.fingerprint(&secp));
        }
        // Its place is free again.
        assert!(r.card().pairings.iter().all(Option::is_none));
    }
}

/// A card of version 3 is turned away before its PIN unless accepted, and
/// then every PIN is asked with a warning; version 4 needs neither.
#[test]
fn version_3_only_when_accepted() {
    for version in VERSIONS {
        let old = version.0 < 4;
        let (k, _) = with(version, |_| {});
        let refusing = k.clone().accept_version_3(|| false);
        let u = user(&[PIN]);
        if old {
            assert!(error(read(&refusing, &u)).contains("Device quirks"));
            assert!(u.asked.lock().unwrap().is_empty());
        } else {
            read(&refusing, &u).unwrap();
        }
        let u = user(&["000000", PIN]);
        read(&k, &u).unwrap();
        assert_eq!(*u.warned.lock().unwrap(), [old, old]);
    }
}

#[test]
fn cards_that_cannot_be_used() {
    let refuse = |version, change: fn(&mut Mock), why: &str| {
        let (k, r) = with(version, change);
        let u = user(&[]);
        let e = error(read(&k, &u));
        assert!(e.contains(why), "{e}");
        assert!(u.asked.lock().unwrap().is_empty(), "no PIN asked");
        assert_eq!(r.card().count(VERIFY), 0);
    };
    for version in [(3, 2), (4, 0)] {
        refuse(version, |m| m.pin = None, "not set up yet");
        refuse(version, |m| m.master = None, "no key yet");
        // A maker the driver does not know.
        refuse(
            version,
            |m| m.maker = SecretKey::from_slice(&[0x12; 32]).unwrap(),
            "not a genuine Keycard",
        );
    }
    refuse((3, 0), |_| {}, "needs 3.1 or later");
    refuse((4, 0), |m| m.lee = true, "another network");
    refuse((4, 0), |m| m.tries = 0, "blocked");
    // One whose certificate is good, but not its own.
    refuse(
        (3, 2),
        |m| {
            m.air = Some(Box::new(|ins, r| {
                if ins == 0x14 {
                    *r.data.last_mut().unwrap() ^= 1;
                }
            }))
        },
        "not a genuine Keycard",
    );
    refuse(
        (3, 2),
        |m| {
            m.air = Some(Box::new(|ins, r| {
                if ins == 0x14 {
                    r.sw = 0x6985
                }
            }))
        },
        "not a genuine Keycard",
    );
}

/// After the PIN is typed, but before the card gets it.
#[test]
fn channels_that_do_not_open() {
    let refuse = |version, change: fn(&mut Mock), why: &str| {
        let (k, r) = with(version, change);
        let e = error(read(&k, &user(&[PIN])));
        assert!(e.contains(why), "{e}");
        assert_eq!(r.card().count(VERIFY), 0);
    };
    for version in [(3, 1), (3, 2)] {
        refuse(version, |m| m.pairing_secret = [1; 32], "pairing password");
    }
    refuse(
        (3, 1),
        |m| m.pairings = vec![Some([0; 32]); 100],
        "no place left",
    );
    // Someone between the signer and a good card: the key agreed on is not
    // the one the card signed for.
    refuse(
        (4, 0),
        |m| {
            m.air = Some(Box::new(|ins, r| {
                if ins == 0x10 {
                    let other = crate::channel::Ephemeral::new().unwrap().public();
                    r.data[..65].copy_from_slice(&other);
                }
            }))
        },
        "not a genuine Keycard",
    );
}

#[test]
fn wrong_pins() {
    for version in VERSIONS {
        let (k, r) = with(version, |_| {});
        let u = user(&["000000"; 5]);
        assert!(error(read(&k, &u)).contains("blocked"));
        assert_eq!(u.asked.lock().unwrap().len(), 3);
        assert_eq!(r.card().count(VERIFY), 3);
        // Given up on after one.
        let (k, _) = with(version, |_| {});
        assert_eq!(read(&k, &user(&["000000"])), Err(Error::Cancelled));
    }
}

#[test]
fn another_wallet() {
    let (k, _) = with((4, 0), |_| {});
    let mut u = user(&[PIN]);
    u.wallet = Some(Fingerprint::from([1; 4]));
    assert!(error(read(&k, &u)).contains("another wallet"));
}

/// The card off the reader after any number of commands: an error, never
/// a half-signed transaction.
#[test]
fn taken_off() {
    for version in VERSIONS {
        for n in 0.. {
            let (k, r) = with(version, |m| m.leaves_after = Some(n));
            match read(&k, &user(&[PIN])) {
                Ok(_) => {
                    assert!(n > 5);
                    break;
                }
                // While it is looked for, the search goes on.
                Err(Error::Device(e)) => assert!(e.contains("taken off"), "{e}"),
                Err(e) => panic!("{e}"),
            }
            assert!(r.card().taken.len() <= n);
        }
    }
}

#[test]
fn signing_test() {
    for version in VERSIONS {
        let (k, _) = with(version, |_| {});
        let wanted: Vec<_> = ScriptType::ALL.map(|t| (t, 0)).to_vec();
        gallium_hw::testing::signing_test(&k, NET, &wanted, &user(&[PIN; 8]));
    }
}

#[test]
fn messages() {
    use bitcoin::hashes::Hash;
    use bitcoin::secp256k1::{Message, ecdsa};
    let secp = Secp256k1::new();
    let path: DerivationPath = "84'/0'/0'/0/3".parse().unwrap();
    let (k, _) = with((4, 0), |_| {});
    let sign = |path, text| k.sign_message(NET, ScriptType::P2wpkh, path, text, &user(&[PIN]));
    let (id, sig) = sign(&path, b"hello").unwrap();
    let digest = bitcoin::sign_message::signed_msg_hash("hello").to_byte_array();
    let id = ecdsa::RecoveryId::from_i32(id.into()).unwrap();
    let sig = ecdsa::RecoverableSignature::from_compact(&sig, id).unwrap();
    let key = secp.recover_ecdsa(&Message::from_digest(digest), &sig);
    let expected = master(WORDS, NET).derive_priv(&secp, &path).unwrap();
    assert_eq!(key.unwrap(), expected.to_keypair(&secp).public_key());
    assert!(error(sign(&path, &[0xFF])).contains("not text"));
    let deep = DerivationPath::from(vec![0u32.into(); 11]);
    assert!(error(sign(&deep, b"hello")).contains("at most 10 steps"));
}

/// A two-of-three with the card's key, and a spend from it.
fn vault(k: &Keycard<Reader>) -> (gallium_core::multisig::Policy, Psbt) {
    let st = ScriptType::P2wshMulti;
    let path = gallium_core::multisig::device_path(k.id(), 0, 0, st).unwrap();
    let key = k.key(NET, &path, &user(&[PIN])).unwrap();
    let policy = policy_with(key, NET, st);
    let p = psbt(&policy, NET);
    (policy, p)
}

/// Replies made up behind the channel, or changed on the air: nothing gets
/// into the transaction.
#[test]
fn bad_replies() {
    let (good, _) = with((4, 0), |_| {});
    let (policy, before) = vault(&good);
    let ms = Multisig {
        name: "Vault",
        policy: &policy,
    };
    let refuse = |change: Box<dyn FnOnce(&mut Mock)>, why: &str| {
        let (k, _) = with((4, 0), change);
        let mut p = before.clone();
        let e = error(k.sign_multisig(&mut p, NET, ms, &user(&[PIN])));
        assert!(e.contains(why), "{e}");
        assert_eq!(p, before);
    };
    // Signed with the keys of another chain code: the second PIN's wallet.
    refuse(
        Box::new(|m| m.master.as_mut().unwrap().chain_code = [9; 32].into()),
        "another PIN",
    );
    refuse(
        Box::new(|m| {
            m.tamper = Some(Box::new(|ins, data, _| {
                if ins == SIGN {
                    // A digit of the signature's R.
                    let at = data.len() - 40;
                    data[at] ^= 1;
                }
            }))
        }),
        "does not verify",
    );
    refuse(
        Box::new(|m| {
            m.tamper = Some(Box::new(|ins, data, _| {
                if ins == SIGN {
                    data.clear()
                }
            }))
        }),
        "a signature",
    );
    refuse(
        Box::new(|m| {
            m.tamper = Some(Box::new(|ins, _, sw| {
                if ins == SIGN {
                    *sw = 0x6985
                }
            }))
        }),
        "refused to sign (status 6985)",
    );
    refuse(
        Box::new(|m| {
            m.air = Some(Box::new(|ins, r| {
                if ins == SIGN {
                    r.data[0] ^= 1
                }
            }))
        }),
        "secure channel is closed",
    );
    refuse(
        Box::new(|m| {
            m.tamper = Some(Box::new(|ins, data, _| {
                if ins == EXPORT {
                    // A private key where the public one should be.
                    data[2] = 0x81;
                }
            }))
        }),
        "a public key",
    );
    // Another key of the same vault signs for itself.
    let (k, _) = with((4, 0), |m| m.master = Some(master(OTHERS[0], NET)));
    let mut p = before.clone();
    k.sign_multisig(&mut p, NET, ms, &user(&[PIN])).unwrap();
    // Someone else's transaction, and one asking for less than all of it.
    let mut p = before.clone();
    for i in &mut p.inputs {
        i.bip32_derivation.clear();
    }
    assert!(error(good.sign(&mut p, NET, &user(&[PIN]))).contains("none of the"));
    let mut p = before.clone();
    p.inputs[1].sighash_type = Some(bitcoin::EcdsaSighashType::Single.into());
    assert!(error(good.sign(&mut p, NET, &user(&[PIN]))).contains("only part"));
}

/// The line `--nfc` prints.
#[test]
fn identified() {
    let state = |version, change: fn(&mut Mock)| {
        let (_, mut r) = with(version, change);
        identify(&mut r).unwrap()
    };
    assert_eq!(state((3, 1), |_| {}), "Keycard (applet 3.1), with a key");
    assert_eq!(state((3, 1), |m| m.pin = None), "Keycard, not set up");
    assert_eq!(
        state((4, 0), |m| m.master = None),
        "Keycard (applet 4.0), no key yet"
    );
    assert_eq!(
        state((4, 0), |m| m.pin = None),
        "Keycard (applet 4.0), not set up"
    );
}
