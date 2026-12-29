//! Account paths typed by the user: which addresses their purpose (BIP43)
//! stands for, and what is wrong with them.

use std::str::FromStr;

use bitcoin::bip32::{ChildNumber, DerivationPath};

use crate::types::{Chain, ScriptType};

/// A derivation path as typed: `m/84'/0'/0'` or `84h/0h/0h`. Returns it
/// without `m/`, and parsed.
pub fn parse(p: &str) -> Result<(String, DerivationPath), String> {
    let p = p.trim();
    let p = if p == "m" {
        ""
    } else {
        p.trim_start_matches("m/")
    }
    .to_string();
    if p.is_empty() {
        return Ok((p, DerivationPath::master()));
    }
    DerivationPath::from_str(&format!("m/{p}"))
        .map(|d| (p, d))
        .map_err(|e| format!("invalid path: {e}"))
}

fn purpose(path: &DerivationPath) -> Option<u32> {
    match path.into_iter().next() {
        Some(ChildNumber::Hardened { index }) => Some(*index),
        _ => None,
    }
}

/// The addresses a path's purpose stands for (44', 49', 84', 86'); `None`:
/// it does not say.
pub fn script_type(path: &DerivationPath) -> Option<ScriptType> {
    let n = purpose(path)?;
    ScriptType::ALL.into_iter().find(|t| t.purpose() == n)
}

/// What speaks against an account of type `t` at `path` on `chain`, for
/// the user to read. Empty: nothing.
pub fn cautions(path: &DerivationPath, t: ScriptType, chain: Chain) -> Vec<String> {
    let mut out = Vec::new();
    let known = purpose(path);
    match (script_type(path), known) {
        (Some(p), Some(n)) if p != t => out.push(format!(
            "m/{n}' is the path of {} addresses: other wallets will not look there for {}.",
            p.label(),
            t.label()
        )),
        (None, Some(n @ (45 | 48 | 87))) => {
            out.push(format!("m/{n}' is the path of multisig keys."))
        }
        _ => {}
    }
    let steps: Vec<ChildNumber> = path.into_iter().copied().collect();
    if matches!(known, Some(44 | 48 | 49 | 84 | 86 | 87))
        && let Some(ChildNumber::Hardened { index }) = steps.get(1)
        && *index != chain.coin_type()
    {
        out.push(format!(
            "The second step is {index}', but on {} it is {}'.",
            chain.name(),
            chain.coin_type()
        ));
    }
    if steps.is_empty() {
        out.push(
            "This is the seed's master key itself: its extended public key and one private key of this account together give away every key of the seed."
                .into(),
        );
    } else if let Some(i) = steps.iter().position(|s| s.is_normal()) {
        out.push(format!(
            "Step {} is not hardened (no '): the extended public key above it and one private key of this account together give away the accounts beside it.",
            i + 1
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> DerivationPath {
        parse(s).unwrap().1
    }

    #[test]
    fn typed_paths() {
        for s in ["m/84'/0'/7'", " 84h/0h/7h ", "84'/0'/7'"] {
            assert_eq!(p(s).to_string(), "84'/0'/7'");
        }
        assert_eq!(p("m"), DerivationPath::master());
        for s in ["m/x", "m/84'/", "m/4294967296", "84'//0'"] {
            assert!(parse(s).is_err(), "{s}");
        }
    }

    /// The type is what the purpose says, never a guess.
    #[test]
    fn purposes() {
        for t in ScriptType::ALL {
            let path = p(&format!("m/{}'/0'/0'", t.purpose()));
            assert_eq!(script_type(&path), Some(t));
            assert!(cautions(&path, t, Chain::Mainnet).is_empty());
        }
        for s in ["m", "m/0'", "m/48'/0'/0'/2'", "m/45'", "m/84/0/0", "m/0'/5"] {
            assert_eq!(script_type(&p(s)), None, "{s}");
        }
    }

    #[test]
    fn what_speaks_against_a_path() {
        let n = |s: &str, t, c| cautions(&p(s), t, c).len();
        use ScriptType::*;
        // Taproot at the native segwit path; test coins; both.
        assert_eq!(n("m/84'/0'/0'", P2tr, Chain::Mainnet), 1);
        assert_eq!(n("m/84'/0'/0'", P2wpkh, Chain::Testnet4), 1);
        assert_eq!(n("m/84'/1'/0'", P2wpkh, Chain::Testnet4), 0);
        assert_eq!(n("m/84'/1'/0'", P2tr, Chain::Mainnet), 2);
        // Not hardened, wherever; the master key.
        assert_eq!(n("m/84'/0'/0", P2wpkh, Chain::Mainnet), 1);
        assert_eq!(n("m/0'/5", P2wpkh, Chain::Mainnet), 1);
        assert_eq!(n("m", P2pkh, Chain::Mainnet), 1);
        // Multisig keys' paths.
        assert_eq!(n("m/48'/0'/0'/2'", P2wpkh, Chain::Mainnet), 1);
        // Unusual, with nothing wrong.
        assert_eq!(n("m/0'", P2pkh, Chain::Mainnet), 0);
        assert_eq!(n("m/84'/0'/7'/3'", P2wpkh, Chain::Mainnet), 0);
    }
}
