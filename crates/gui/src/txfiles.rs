//! Transactions as files at the top of drives (a memory card, a USB
//! stick): the review's PSBT saved for what signs from files, its signed
//! copies found again, whatever their names, the signed transaction saved,
//! and any transaction's file loaded.

use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Psbt, Transaction};
use gallium_core::device;

use crate::setupfiles;

/// Longest file read: devices take PSBTs of 2 MB, and hex is twice that.
const MAX_SIZE: u64 = 5 * 1024 * 1024;
/// Most files of the right kind looked into on one drive.
const MAX_FILES: usize = 500;
/// Most files offered to load.
const MAX_OFFERED: usize = 50;
/// How many names to try before giving up.
const MAX_NAMES: usize = 100;
/// What devices and wallets call them: a PSBT, or the finished transaction.
const KINDS: [&str; 3] = ["psbt", "txn", "tx"];

/// The start of its file's name: the transaction's, so that one can be told
/// from another on the device's list.
fn stem(tx: &Transaction) -> String {
    let txid = tx.compute_txid().to_string();
    format!("gallium-{}", &txid[..8])
}

/// A plain file's bytes; `None` for anything else (a link, a device) and
/// for one too long.
fn read(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    let m = std::fs::symlink_metadata(path)?;
    if !m.is_file() || m.len() > MAX_SIZE {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_SIZE + 1)
        .read_to_end(&mut bytes)?;
    Ok((bytes.len() as u64 <= MAX_SIZE).then_some(bytes))
}

/// Saves `psbt` at the top of `dir`: the file's name.
pub fn save(dir: &Path, psbt: &Psbt) -> std::io::Result<String> {
    write(dir, &stem(&psbt.unsigned_tx), "psbt", &psbt.serialize())
}

/// Saves the signed `tx` at the top of `dir`, as hex: the file's name.
pub fn save_signed(dir: &Path, tx: &Transaction) -> std::io::Result<String> {
    write(dir, &stem(tx), "txn", serialize_hex(tx).as_bytes())
}

/// Writes a file, on the drive for good when this returns. An existing one
/// is never replaced; one that is the same already will do.
fn write(dir: &Path, stem: &str, kind: &str, bytes: &[u8]) -> std::io::Result<String> {
    for n in 1..MAX_NAMES {
        let name = match n {
            1 => format!("{stem}.{kind}"),
            n => format!("{stem}-{n}.{kind}"),
        };
        let path = dir.join(&name);
        match std::fs::File::create_new(&path) {
            Ok(mut f) => {
                f.write_all(bytes)?;
                f.sync_all()?;
                return Ok(name);
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                if read(&path).is_ok_and(|b| b.as_deref() == Some(bytes)) {
                    return Ok(name);
                }
            }
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("no free file name"))
}

/// The files at the top of `dir` that a transaction's name says they are.
fn candidates(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let hidden = p
                .file_name()
                .is_none_or(|n| n.to_string_lossy().starts_with('.'));
            let kind = p.extension().unwrap_or_default();
            !hidden && KINDS.iter().any(|k| kind.eq_ignore_ascii_case(k))
        })
        .take(MAX_FILES)
        .collect();
    paths.sort();
    Ok(paths)
}

/// The transactions on `drives`: each file's name and drive, for the
/// screen, and its path; and whether a drive could not be looked at.
pub fn list(drives: &[PathBuf]) -> (Vec<(String, PathBuf)>, bool) {
    let mut out = Vec::new();
    let mut unreadable = false;
    for dir in drives {
        let Ok(paths) = candidates(dir) else {
            unreadable = true;
            continue;
        };
        for path in paths {
            if out.len() < MAX_OFFERED && text(&path).is_some() {
                let label = format!("{} ({})", setupfiles::name(&path), setupfiles::name(dir));
                out.push((label, path));
            }
        }
    }
    (out, unreadable)
}

/// The transaction in a file, as text to paste; `None` if there is none.
pub fn text(path: &Path) -> Option<String> {
    device::tx_file_text(&read(path).ok()??).ok()
}

/// What was found of a transaction on the drives.
#[derive(Debug, Default)]
pub struct Found {
    /// It, with the signatures found added; `None`: nothing new.
    pub psbt: Option<Psbt>,
    /// Inputs a file had a signature for that is not valid.
    pub bad: Vec<usize>,
    /// Whether a drive could not be looked at.
    pub unreadable: bool,
}

/// Looks for files of the same transaction as `psbt` at the top of `drives`
/// and adds their signatures, those that verify ([`device::merge`]).
pub fn look(drives: &[PathBuf], psbt: &Psbt) -> Found {
    let mut out = Found::default();
    // As merging leaves it, to tell what is new.
    let mut merged = psbt.clone();
    if device::merge(&mut merged, psbt.clone()).is_err() {
        return out;
    }
    let before = merged.clone();
    for dir in drives {
        let Ok(paths) = candidates(dir) else {
            out.unreadable = true;
            continue;
        };
        for path in paths {
            let Ok(Some(bytes)) = read(&path) else {
                continue;
            };
            let Ok(other) = device::parse_tx_file(&bytes) else {
                continue;
            };
            // Another transaction's is an error: passed over.
            if let Ok(m) = device::merge(&mut merged, other) {
                out.bad.extend(m.bad);
            }
        }
    }
    out.bad.sort_unstable();
    out.bad.dedup();
    out.psbt = (merged != before).then_some(merged);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::Network;
    use gallium_core::types::ScriptType;
    use gallium_hw::testing::{OTHERS, cosign, policy, psbt};

    const WORDS: &str = "all all all all all all all all all all all all";

    struct Folder(PathBuf);

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn card(name: &str) -> Folder {
        let dir = std::env::temp_dir().join(format!("gallium-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Folder(dir)
    }

    fn unsigned() -> Psbt {
        let net = Network::Bitcoin;
        psbt(&policy(WORDS, net, ScriptType::P2wshMulti), net)
    }

    fn signed(psbt: &Psbt, words: &str) -> Psbt {
        let mut p = psbt.clone();
        cosign(&mut p, words, Network::Bitcoin);
        p
    }

    #[test]
    fn saved_and_never_over_a_file() {
        let d = card("tx-save");
        let p = unsigned();
        let name = save(&d.0, &p).unwrap();
        assert!(name.starts_with("gallium-") && name.ends_with(".psbt") && name.len() == 21);
        assert_eq!(std::fs::read(d.0.join(&name)).unwrap(), p.serialize());
        // The same again is the same file; another gets another name.
        assert_eq!(save(&d.0, &p).unwrap(), name);
        let second = save(&d.0, &signed(&p, OTHERS[0])).unwrap();
        assert_eq!(second, name.replace(".psbt", "-2.psbt"));
        assert_eq!(std::fs::read(d.0.join(&name)).unwrap(), p.serialize());
        assert!(save(&d.0.join("GONE"), &p).is_err());
    }

    /// Two signers' files are put together; what is not this transaction's
    /// changes nothing.
    #[test]
    fn signed_files_are_found() {
        let d = card("tx-look");
        let p = unsigned();
        let drives = [d.0.clone(), d.0.join("GONE")];
        let put = |n: &str, b: &[u8]| std::fs::write(d.0.join(n), b).unwrap();
        save(&d.0, &p).unwrap();
        put("notes.psbt", b"not one");
        put("empty.txn", b"");
        let mut other = p.clone();
        other.unsigned_tx.output.pop();
        other.outputs.pop();
        put("other.psbt", &other.serialize());
        let one = signed(&p, OTHERS[0]);
        put(".hidden.psbt", &one.serialize());
        put("wrong-kind.txt", &one.serialize());
        let found = look(&drives, &p);
        assert!(found.psbt.is_none() && found.bad.is_empty() && found.unreadable);

        // As text, as some write it.
        put("any name.PSBT", format!("{one}\n").as_bytes());
        let half = look(&drives, &p).psbt.unwrap();
        assert!(!device::finalize(&mut half.clone()));
        assert!(look(&drives, &half).psbt.is_none(), "nothing new");
        put("b-signed.psbt", &signed(&p, OTHERS[1]).serialize());
        let mut all = look(&drives, &p).psbt.unwrap();
        assert!(device::finalize(&mut all));
    }

    /// A Coldcard set to delete PSBTs leaves only the finished transaction.
    #[test]
    fn a_finished_transaction_will_do() {
        let d = card("tx-final");
        let p = unsigned();
        let done = signed(&signed(&p, OTHERS[0]), OTHERS[1]);
        let tx = done.extract_tx_unchecked_fee_rate();
        std::fs::write(d.0.join("x.txn"), serialize_hex(&tx)).unwrap();
        let mut found = look(std::slice::from_ref(&d.0), &p).psbt.unwrap();
        assert!(device::finalize(&mut found));
        assert_eq!(found.extract_tx_unchecked_fee_rate(), tx);
    }

    /// The signed transaction is saved beside its PSBT, and both can be
    /// loaded again, as can one written as bytes.
    #[test]
    fn saved_ones_can_be_loaded() {
        let d = card("tx-load");
        let p = unsigned();
        let done = signed(&signed(&p, OTHERS[0]), OTHERS[1]);
        let tx = done.extract_tx_unchecked_fee_rate();
        let psbt = save(&d.0, &p).unwrap();
        let txn = save_signed(&d.0, &tx).unwrap();
        assert_eq!(txn, psbt.replace(".psbt", ".txn"));
        assert_eq!(save_signed(&d.0, &tx).unwrap(), txn);
        let bytes = bitcoin::consensus::serialize(&tx);
        std::fs::write(d.0.join("z.tx"), bytes).unwrap();
        std::fs::write(d.0.join("notes.txn"), "nothing").unwrap();

        let (files, unreadable) = list(&[d.0.clone(), d.0.join("GONE")]);
        assert!(unreadable);
        let texts: Vec<String> = files.iter().map(|(_, p)| text(p).unwrap()).collect();
        let hex = serialize_hex(&tx);
        assert_eq!(texts, [p.to_string(), hex.clone(), hex]);
        assert!(files[0].0.starts_with(&psbt), "{}", files[0].0);
        for t in &texts {
            assert!(device::parse_tx_text(t).is_ok());
        }
    }

    #[test]
    fn bad_signatures_are_left_out() {
        let d = card("tx-bad");
        let p = unsigned();
        let mut bad = signed(&p, OTHERS[0]);
        // Input 0's signatures put on input 1.
        bad.inputs[1].partial_sigs = bad.inputs[0].partial_sigs.clone();
        std::fs::write(d.0.join("x.psbt"), bad.serialize()).unwrap();
        let found = look(std::slice::from_ref(&d.0), &p);
        assert_eq!(found.bad, [1]);
        let got = found.psbt.unwrap();
        assert!(!got.inputs[0].partial_sigs.is_empty());
        assert!(got.inputs[1].partial_sigs.is_empty());
    }
}
