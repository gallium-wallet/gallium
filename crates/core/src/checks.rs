//! What was checked of a wallet, and when, for its Information window: kept
//! in the wallet file by the main app. It is a memo for the user; nothing
//! is allowed or refused because of it.

use std::fmt;
use std::str::FromStr;

use bitcoin::bip32::Fingerprint;

use crate::keys::KeychainKind;
use crate::wallet::Wallet;

/// Latest time taken from a file: the end of the year 9999.
const MAX_TIME: u64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Check {
    /// A saved setup was compared with this multisig and is the same.
    Backup,
    /// The key's device gave exactly the public key this wallet has.
    Key(Fingerprint),
    /// The key passed the signing test.
    Signed(Fingerprint),
}

impl fmt::Display for Check {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Check::Backup => write!(f, "backup"),
            Check::Key(fp) => write!(f, "key:{fp}"),
            Check::Signed(fp) => write!(f, "signed:{fp}"),
        }
    }
}

impl FromStr for Check {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        let fp = |s: &str| Fingerprint::from_str(s).map_err(|_| ());
        match s.split_once(':') {
            None if s == "backup" => Ok(Check::Backup),
            Some(("key", s)) => Ok(Check::Key(fp(s)?)),
            Some(("signed", s)) => Ok(Check::Signed(fp(s)?)),
            _ => Err(()),
        }
    }
}

impl Wallet {
    /// When `check` last came out right (Unix time), if it ever did.
    pub fn checked(&self, check: Check) -> Option<u64> {
        self.checks.get(&check).copied()
    }

    /// Notes that `check` came out right at `time`. One that is not about
    /// this wallet, or a time that cannot be, is left out.
    pub fn set_checked(&mut self, check: Check, time: u64) {
        let mine = match check {
            Check::Backup => self.keychains.iter().any(|k| k.policy().is_some()),
            Check::Key(fp) | Check::Signed(fp) => self.keychains.iter().any(|k| match &k.kind {
                KeychainKind::Multisig(p) => p.keys.iter().any(|k| k.fingerprint == fp),
                KeychainKind::Account {
                    master_fingerprint, ..
                } => *master_fingerprint == fp,
                _ => false,
            }),
        };
        if mine && (1..=MAX_TIME).contains(&time) && self.checks.insert(check, time) != Some(time) {
            self.touch();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Chain;

    /// Kept in the file and read back; what is not about the wallet's own
    /// keys, or is no check at all, is dropped.
    #[test]
    fn checks_are_kept_with_the_wallet() {
        let (mut w, _) = Wallet::demo(Chain::Mainnet);
        let fp = w
            .keychains
            .iter()
            .find_map(|k| match &k.kind {
                KeychainKind::Account {
                    master_fingerprint, ..
                } => Some(*master_fingerprint),
                _ => None,
            })
            .unwrap();
        let other = Fingerprint::from([1, 2, 3, 4]);
        let before = w.version();
        for c in [Check::Backup, Check::Key(other), Check::Signed(other)] {
            w.set_checked(c, 5);
            assert_eq!(w.checked(c), None, "{c}");
        }
        w.set_checked(Check::Key(fp), 0);
        w.set_checked(Check::Key(fp), u64::MAX);
        assert_eq!((w.checked(Check::Key(fp)), w.version()), (None, before));
        w.set_checked(Check::Signed(fp), 1_800_000_000);
        assert_ne!(w.version(), before, "it is to be saved");

        let mut d = w.snapshot("demo");
        for k in [
            "nonsense".to_string(),
            "backup".into(),
            format!("key:{other}"),
            "signed:".into(),
        ] {
            d.checks.insert(k, 7);
        }
        d.checks.insert(format!("key:{fp}"), u64::MAX);
        let (r, _) = Wallet::restore(&d, "demo").unwrap();
        assert_eq!(r.checks.len(), 1);
        assert_eq!(r.checked(Check::Signed(fp)), Some(1_800_000_000));
    }
}
