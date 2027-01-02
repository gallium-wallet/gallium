//! The device: answers the main app's calls, and walks the user through
//! the ones that need them (passwords, reviews) on the device's screen.
//!
//! Runs on the UI thread. Key derivation (Argon2) runs on worker threads
//! and comes back through the event loop; file writes go through one
//! writer thread, in order.

use std::any::Any;
use std::cell::RefCell;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::time::Duration;

use bitcoin::Psbt;
use gallium_core::custody::FileKeys;
use gallium_core::keys::AddrPath;
use gallium_core::policy::{self, Approval, ApprovalKind, Violation};
use gallium_core::types::{Chain, ScriptType};
use gallium_core::watch::WatchItem;
use gallium_pipe::{
    AccountSpec, Call, ErrorCode, Imported, KeySpec, MAX_HELD, Outbox, Reply, Request, Response,
    SeedId, VERSION, WalletData, WalletId,
};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use zeroize::Zeroizing;

use crate::entropy;
use crate::scan;
use crate::seed_entry::{self, SeedEntry};
use crate::slip39;
use crate::wallets::{self, HeldSeed, KeyId, OpenWallet, Wallets, key_ids};
use crate::{Page, SignerWindow, page};
use gallium_core::electrum;

/// Most private keys exported at once.
const MAX_EXPORT: usize = 10_000;
const SIGNER: &str = concat!("Gallium Signer ", env!("CARGO_PKG_VERSION"));

/// Longest message accepted for signing.
const MAX_MESSAGE: usize = 4096;
/// Most keys in one import.
const MAX_IMPORT: usize = 100;

// ------------------------------------------------------------ pages

const TEXT: i32 = 0;
pub(crate) const AMOUNT: i32 = 1;
pub(crate) const ADDRESS: i32 = 2;
const WORD: i32 = 3;
const HOLD: i32 = 4;
const PASSWORD: i32 = 5;
pub(crate) const RESULT: i32 = 6;
const QR: i32 = 7;
/// A blank 3×3 grid for a Trezor One's PIN (positions only).
const PIN_GRID: i32 = 9;
/// Randomness for a new seed: a pad for the mouse, bars for progress.
pub(crate) const ENTROPY: i32 = 11;
/// A large QR code for a device's camera.
const BIG_QR: i32 = 12;
/// The camera, reading a device's QR codes.
pub(crate) const CAMERA: i32 = 13;
/// Several things to pick one of.
pub(crate) const CHOICE: i32 = 14;
/// Longest plain-text code read as an answer.
const MAX_TEXT_CODE: usize = gallium_hw_qr::MAX_TEXT;
/// Longest message sent to a QR device to sign: it has to fit one code.
const MAX_QR_MESSAGE: usize = 1000;
/// How long each code of an animated QR code is shown.
const QR_FRAME: Duration = Duration::from_millis(250);

/// Standard accounts per script type sent for looking up a typed seed.
const LOOKUP_ACCOUNTS: u32 = 5;

/// Word counts an Electrum seed is typed in: 2.x seeds have 12 or 13,
/// old ones 12 or 24, 2FA seeds from before Electrum 2.7 mostly 24 or 25.
const ELECTRUM_WORDS: [u32; 4] = [12, 13, 24, 25];
/// Words of a new seed asked back.
const QUIZ_WORDS: usize = 3;

const LED_IDLE: i32 = 0;
const LED_WAITING: i32 = 1;
const LED_ALERT: i32 = 2;
/// Blinking green: reading a card on the NFC reader, or looking for one.
const LED_READING: i32 = 3;

/// An address's full derivation path (`[fingerprint] m/…`), or its origin
/// for imported keys.
fn path_of(w: &gallium_core::wallet::Wallet, info: &gallium_core::wallet::AddressInfo) -> String {
    w.keychains()[info.keychain as usize].path_text(info.path)
}

fn text(title: &str, big: &str, body: &str) -> Page {
    Page {
        big: big.into(),
        body: body.into(),
        ..page(TEXT, title)
    }
}

/// Asked on the first run, on Linux.
pub fn reader_page() -> Page {
    Page {
        question: true,
        ..text(
            "SCREEN READER",
            "Do you use one?",
            "A program that reads\nwindows aloud. If not,\nits way in is closed:\nother programs could\nuse it too.\nLater: Settings, Devices.",
        )
    }
}

fn warn(p: Page) -> Page {
    Page { tone: 2, ..p }
}

/// A background `job`; `None` if it panicked. Nothing the job used may be
/// used again then: it owns all of it.
fn caught<T>(job: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)).ok()
}

/// What a call is told when the signer's own background job panicked.
const JOB_FAILED: &str = "the signer's work failed unexpectedly";

/// A change to a wallet that did not reach its file.
fn not_written(what_now: &str) -> Page {
    result(
        false,
        &format!("The wallet file could\nnot be written.\n\n{what_now}"),
    )
}

/// Keys added, but not written: the next save stores them, but the wallet
/// lists their addresses only once they are imported again.
const KEYS_NOT_WRITTEN: &str = "Do not use the keys yet:\nimport them again.";
/// A password set or removed, but the file not written (or its `.bak` not removed).
const PASSWORD_NOT_WRITTEN: &str = "Keep the old password too:\nthe next save tries again.";

/// A device's `job`, a panic in it (or in a library it calls) turned into
/// an error, so the call ends and says so.
fn no_panic<T>(
    name: &str,
    job: impl FnOnce() -> Result<T, gallium_hw::Error>,
) -> Result<T, gallium_hw::Error> {
    caught(job).unwrap_or_else(|| {
        Err(gallium_hw::Error::Device(format!(
            "{name}: its driver failed unexpectedly"
        )))
    })
}

/// Before an old Electrum seed (1.x) is kept: what legacy means.
fn legacy_page() -> Page {
    warn(text(
        "LEGACY SEED",
        "Electrum 1.x",
        "An old Electrum seed: not\nBIP32, legacy addresses of\nuncompressed keys. Spends\ncost more in fees; only\nElectrum and Gallium read\nit. Think of moving the\ncoins to a new seed.",
    ))
}

/// Hex digits of an old Electrum seed of `words` words (three words are
/// eight digits).
fn hex_digits(words: u32) -> usize {
    words as usize / 3 * 8
}

/// An old Electrum seed typed as hex digits: to compare with the paper,
/// and what it is kept as.
pub fn hex_pages(hex: &str, words: usize) -> Vec<Page> {
    let mut shown = Zeroizing::new(String::with_capacity(hex.len() * 2));
    for (i, c) in hex.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            shown.push(if i % 16 == 0 { '\n' } else { ' ' });
        }
        shown.push(c);
    }
    vec![
        warn(text(
            "COMPARE",
            "No checksum",
            &Zeroizing::new(format!(
                "{}\n\nSame as your paper? A wrong\ndigit opens another, empty\nwallet. ✕ to cancel.",
                shown.as_str()
            )),
        )),
        text(
            "KEPT AS WORDS",
            &format!("{words} words"),
            "Electrum's old words for\nthese digits: the same seed.\nShow seed shows the words,\nnot the digits.",
        ),
    ]
}

/// Before setting the passwords of `n` new key files.
pub fn key_file_page(n: usize) -> Page {
    let (seed, it) = if n == 1 {
        ("This seed goes in a\nkey file", "it")
    } else {
        ("Each seed goes in a\nkey file", "them")
    };
    text(
        "KEY FILE",
        if n == 1 {
            "Its own file"
        } else {
            "Their own files"
        },
        &format!(
            "{seed} apart from the\nwallet file, with its own\npassword, in the signer's\nkeys folder. Move {it} to\n“Gallium Keys” on a drive\nif you like; back {it} up."
        ),
    )
}

fn groups(addr: &str) -> ModelRc<SharedString> {
    let g: Vec<SharedString> = addr
        .chars()
        .collect::<Vec<_>>()
        .chunks(4)
        .map(|c| c.iter().collect::<String>().into())
        .collect();
    ModelRc::new(VecModel::from(g))
}

fn address(title: &str, big: &str, addr: &str, body: &str, verified: bool) -> Page {
    Page {
        big: big.into(),
        groups: groups(addr),
        body: body.into(),
        verified,
        ..page(ADDRESS, title)
    }
}

fn hold(big: &str, body: &str) -> Page {
    Page {
        big: big.into(),
        body: body.into(),
        ..page(HOLD, "SIGN?")
    }
}

fn password(title: &str, body: &str, error: Option<&str>) -> Page {
    Page {
        body: body.into(),
        unit: error.unwrap_or("").into(),
        ..page(PASSWORD, title)
    }
}

fn result(ok: bool, body: &str) -> Page {
    Page {
        big: if ok { "✓" } else { "✕" }.into(),
        body: body.into(),
        tone: if ok { 1 } else { 2 },
        ..page(RESULT, "DONE")
    }
}

/// `0.12 000 000` (BTC, sats in groups of three).
fn btc(sats: u64) -> String {
    let (whole, frac) = (sats / 100_000_000, sats % 100_000_000);
    format!(
        "{whole}.{:02} {:03} {:03}",
        frac / 1_000_000,
        frac / 1000 % 1000,
        frac % 1000
    )
}

// ------------------------------------------------------------ watch-only

/// Most items in one watch request.
const MAX_WATCH: usize = 1000;
/// Items shown one by one on the device; the rest are counted.
const WATCH_PAGES: usize = 12;

/// What a new wallet is made of.
enum NewKind {
    /// A random seed (demo wallets).
    Demo,
    /// A kept seed's accounts (a copy of its secrets).
    Seed {
        chain: Chain,
        secrets: wallets::Sealed,
        accounts: Vec<AccountSpec>,
        seed: SeedId,
    },
    Watch {
        chain: Chain,
        items: Vec<WatchItem>,
        default_type: ScriptType,
    },
    /// A wallet already put together (kept keys, multisig) with its
    /// secrets; `seeds` are forgotten once it is written.
    Built {
        wallet: Box<gallium_core::wallet::Wallet>,
        secrets: wallets::Sealed,
        seeds: Vec<SeedId>,
        /// New key files of seeds kept apart, written with the wallet.
        key_files: Vec<crate::keyfiles::PendingKeyFile>,
    },
}

fn fingerprint(fp: Option<&str>) -> Result<Option<bitcoin::bip32::Fingerprint>, String> {
    fp.map(|f| bitcoin::bip32::Fingerprint::from_str(f).map_err(|e| e.to_string()))
        .transpose()
}

/// The signing test for keys the signer holds: `secrets` alone must sign
/// for the first address of every account of `w` (`holder`: as the
/// multisig key with this fingerprint).
pub(crate) fn test_here(
    w: &gallium_core::wallet::Wallet,
    holder: Option<&str>,
    secrets: &gallium_core::secrets::Secrets,
) -> Result<(), String> {
    let proofs = gallium_hw::proof::Proof::all(w, fingerprint(holder)?, true)?;
    gallium_hw::proof::with_secrets(&proofs, secrets)
        .map_err(|e| format!("signing test failed, no wallet made: {e}"))
}

/// Before a device's signing test.
pub fn test_page(name: &str, fp: &str) -> Page {
    text(
        "SIGNING TEST",
        name,
        &format!(
            "[{fp}] signs a made-up\npayment back to this\nwallet. It can never be\nsent; only the signature\nis checked.\n\n✓ starts."
        ),
    )
}

/// Private keys to keep for the wizard, and their public keys for the app.
fn kept_keys(
    keys: Vec<bitcoin::PrivateKey>,
    chain: Chain,
) -> Result<(HeldSeed, Vec<gallium_pipe::HeldKey>), String> {
    let held = HeldSeed::from_keys(keys, chain)?;
    let list = held.held_keys()?;
    Ok((held, list))
}

/// Parses watch items; returns them and per-item errors (never echoing
/// the item: it may be a private key pasted by mistake).
fn parse_watch(items: &[String], chain: Chain) -> Result<(Vec<WatchItem>, Vec<String>), String> {
    if items.is_empty() || items.len() > MAX_WATCH {
        return Err(format!("watch 1 to {MAX_WATCH} items at a time"));
    }
    let (ok, errors) = gallium_core::watch::parse_list(&items.join("\n"), chain);
    let errors = errors
        .into_iter()
        .map(|(line, e)| format!("item {line}: {e}"))
        .collect();
    Ok((ok, errors))
}

/// The way the user chose to connect `device`.
fn hw_via(device: &str, via: Option<gallium_pipe::Via>) -> Result<Option<gallium_hw::Via>, String> {
    if via.is_some() && device != "trezor" {
        return Err("only a Trezor is connected in more than one way".into());
    }
    Ok(via.map(|v| match v {
        gallium_pipe::Via::Usb => gallium_hw::Via::Usb,
        gallium_pipe::Via::Bluetooth => gallium_hw::Via::Bluetooth,
    }))
}

/// The name of a device whose export files are taken, if it is one and on.
fn exporting(device: &str) -> Result<String, String> {
    if device != "coldcard" {
        return Err("no export files are read for this device".into());
    }
    crate::hw::check_on(device)?;
    Ok(gallium_core::types::device_name(device).to_string())
}

/// The BIP48 key at `path` in a device's export files, all of one wallet.
fn export_key(
    files: &[String],
    path: &bitcoin::bip32::DerivationPath,
    network: bitcoin::Network,
) -> Result<gallium_core::multisig::MultiKey, String> {
    use bitcoin::bip32::ChildNumber;
    let script_type = match path.as_ref().get(3) {
        Some(ChildNumber::Hardened { index: 2 }) => ScriptType::P2wshMulti,
        Some(ChildNumber::Hardened { index: 1 }) => ScriptType::P2shP2wshMulti,
        _ => return Err(format!("it has only BIP48 keys, not {path}")),
    };
    let mut found: Option<gallium_core::multisig::MultiKey> = None;
    for f in files.iter().take(gallium_hw_qr::ur::MAX_EXPORTS) {
        let k =
            gallium_hw_qr::ur::multisig_json(f, network, script_type).map_err(|e| e.to_string())?;
        if found
            .as_ref()
            .is_some_and(|o| o.fingerprint != k.fingerprint)
        {
            return Err("the files are of different wallets".into());
        }
        if found.as_ref().is_none_or(|o| o.path != *path) {
            found = Some(k);
        }
    }
    found.filter(|k| k.path == *path).ok_or(format!(
        "no key for m/{path} in it: export that account number too"
    ))
}

/// "2 accounts, 5 addresses".
fn count_items(items: &[WatchItem]) -> String {
    let accts = items
        .iter()
        .filter(|i| matches!(i, WatchItem::Account { .. }))
        .count();
    let addrs = items.len() - accts;
    let n = |k: usize, one: &str, many: &str| format!("{k} {}", if k == 1 { one } else { many });
    match (accts, addrs) {
        (0, b) => n(b, "address", "addresses"),
        (a, 0) => n(a, "account", "accounts"),
        (a, b) => format!(
            "{}, {}",
            n(a, "account", "accounts"),
            n(b, "address", "addresses")
        ),
    }
}

/// One page per keychain of `w` from index `from` on: accounts show
/// their first receive address (compare it with the wallet the key came
/// from), addresses themselves.
fn watch_pages(w: &gallium_core::wallet::Wallet, from: usize) -> Vec<Page> {
    keychain_pages(w, from, "WATCH ACCOUNT", None)
}

/// With `scan_on` (a QR device), each account's page is followed
/// by its first address as a QR code, for the device to check (Passport:
/// Verify Address).
fn keychain_pages(
    w: &gallium_core::wallet::Wallet,
    from: usize,
    account_title: &str,
    scan_on: Option<&gallium_hw_qr::Profile>,
) -> Vec<Page> {
    use gallium_core::keys::KeychainKind;
    let kcs = &w.keychains()[from.min(w.keychains().len())..];
    let mut pages = Vec::new();
    for (i, k) in kcs.iter().take(WATCH_PAGES).enumerate() {
        let n = format!("{} of {}", i + 1, kcs.len());
        match &k.kind {
            KeychainKind::Account {
                xpub,
                script_type,
                path,
                ..
            } => {
                let first = w
                    .peek_fresh(k.id, false)
                    .map(|a| w.addr(a).address.to_string())
                    .unwrap_or_default();
                let x = xpub.to_string();
                let short = format!("{}…{}", &x[..12], &x[x.len() - 8..]);
                pages.push(address(
                    account_title,
                    &n,
                    &first,
                    &format!(
                        "{}\n{short}\n{}\nfirst receive address",
                        script_type.label(),
                        k.origin()
                    ),
                    false,
                ));
                if let Some(p) = scan_on
                    && !first.is_empty()
                    && p.verifies(path)
                {
                    pages.push(Page {
                        qr: crate::qr::image(&first),
                        body: p.verify_steps(false).into(),
                        ..page(QR, account_title)
                    });
                }
            }
            KeychainKind::Watched { address: a } => {
                let t = w
                    .addresses()
                    .iter()
                    .find(|x| x.keychain == k.id)
                    .map(|x| x.script_type.label())
                    .unwrap_or_default();
                pages.push(address("WATCH ADDRESS", &n, &a.to_string(), t, false));
            }
            KeychainKind::Multisig(p) => {
                let first = w
                    .peek_fresh(k.id, false)
                    .map(|a| w.addr(a).address.to_string())
                    .unwrap_or_default();
                let fps: Vec<String> = p.keys.iter().map(|k| k.fingerprint.to_string()).collect();
                pages.push(address(
                    "MULTISIG",
                    &n,
                    &first,
                    &format!(
                        "{} · {}\nkeys {}\nfirst receive address",
                        p.size(),
                        p.script_type.label(),
                        fps.join(" ")
                    ),
                    false,
                ));
            }
            KeychainKind::ElectrumOld { mpk } => {
                let first = w
                    .peek_fresh(k.id, false)
                    .map(|a| w.addr(a).address.to_string())
                    .unwrap_or_default();
                pages.push(address(
                    "LEGACY SEED",
                    &n,
                    &first,
                    &format!(
                        "Electrum old seed (1.x)\nlegacy, uncompressed keys\n[{}]\nfirst receive address",
                        mpk.fingerprint()
                    ),
                    false,
                ));
            }
            KeychainKind::Imported { .. } => {}
        }
    }
    if kcs.len() > WATCH_PAGES {
        pages.push(text(
            "WATCH",
            &format!("+{} more", kcs.len() - WATCH_PAGES),
            "not shown one by one",
        ));
    }
    pages
}

// ------------------------------------------------------------ flows

type Then = Box<dyn FnOnce(&mut Device, u64)>;
type OnPassword = Box<dyn FnOnce(&mut Device, u64, Zeroizing<String>)>;
type OnWork = Box<dyn FnOnce(&mut Device, u64, Box<dyn Any + Send>)>;
type KeysDone = Box<dyn FnOnce(&mut Device, u64, Vec<bitcoin::PrivateKey>)>;
type KeyFilesDone = Box<dyn FnOnce(&mut Device, u64, Vec<crate::keyfiles::PendingKeyFile>)>;

/// What the device is waiting for in the current device call.
enum Step {
    /// Pages shown; ✓ on the last one (or hold-to-sign) continues.
    Pages(Then),
    /// A password page; ✓ submits it.
    Password(OnPassword),
    /// Key derivation on a worker thread; the buttons do nothing.
    Working(OnWork),
    /// Seed words being typed (see `seed_entry`); done when complete.
    Seed(Box<SeedStep>),
    /// One of a few answers asked for (see [`Device::choose`]).
    Choice(Box<ChoiceStep>),
    /// Randomness for a new seed being collected; ✓ once it is enough.
    Entropy(Box<EntropyStep>),
    /// The camera is reading QR codes; done once a whole message is in.
    Scan(Box<ScanStep>),
    /// A USB hardware wallet is at work (worker thread); ✕ stops it.
    Hardware(Box<HwStep>),
}

/// A driver call on its worker thread (see [`Device::on_device`]).
struct HwStep {
    name: &'static str,
    /// What to check on the device when it asks for confirmation.
    confirm: String,
    cancel: Arc<AtomicBool>,
    /// The driver waits for something typed here (see [`Device::hw_ask`]).
    answer: Option<std::sync::mpsc::Sender<Zeroizing<String>>>,
    /// The driver waits for one of its choices (see [`Device::hw_choose`]).
    choice: Option<std::sync::mpsc::Sender<usize>>,
    /// The one choice is ✓ (see [`Device::hw_same_code`]).
    only_yes: bool,
    /// What it has done and, last, does now.
    steps: Vec<&'static str>,
    /// It is used over Bluetooth: a blue light blinks.
    bluetooth: bool,
    /// A card on an NFC reader (it asked for one): working means reading.
    nfc: bool,
    done: OnWork,
}

type OnScanned = Box<dyn FnOnce(&mut Device, u64, String, Vec<u8>)>;
type OnChoice = Box<dyn FnOnce(&mut Device, u64, usize)>;

struct ScanStep {
    live: Option<scan::Live>,
    reader: gallium_hw_qr::ur::Scanner,
    title: String,
    hint: String,
    progress: String,
    problem: String,
    picture: slint::Image,
    /// The camera was opened again once access was given.
    restarted: bool,
    /// A plain-text code is the answer too (kind "text"), not only UR.
    plain: bool,
    then: OnScanned,
}

impl ScanStep {
    fn page(&self) -> Page {
        let live = self.live.as_ref();
        let body = match live.and_then(|l| l.waiting()) {
            Some(why) => why.to_string(),
            None => format!(
                "{}\n{}",
                self.hint,
                live.map(|l| l.name()).unwrap_or_default()
            ),
        };
        Page {
            big: if self.progress.is_empty() {
                "looking for a code…".into()
            } else {
                self.progress.as_str().into()
            },
            unit: self.problem.as_str().into(),
            body: body.into(),
            qr: self.picture.clone(),
            ..page(CAMERA, &self.title)
        }
    }
}

/// Drops a camera later, outside the timer callback that may be running.
fn drop_later(live: Option<scan::Live>) {
    if let Some(l) = live {
        slint::Timer::single_shot(Duration::ZERO, move || drop(l));
    }
}

struct SeedStep {
    entry: SeedEntry,
    passphrase: bool,
    chain: Chain,
    shuffled: bool,
    /// A new seed whose words are being asked back (a quiz).
    new_seed: Option<Words>,
    /// SLIP-39 shares being typed: the ones in so far.
    shares: Option<Box<Shares>>,
    /// An Electrum seed (its type is found from the words).
    electrum: bool,
}

/// Seed words, once all are in: BIP39, or an Electrum seed of its type.
enum Words {
    Bip39(bip39::Mnemonic),
    /// Its type is found again from the words.
    Electrum(Zeroizing<String>),
}

/// One of a few answers, clicked or typed on the seed entry page.
struct ChoiceStep {
    page: Page,
    options: Vec<&'static str>,
    then: OnChoice,
}

struct Shares {
    collector: slip39::Collector,
    /// Words per share (20 or 33).
    words: usize,
}

struct EntropyStep {
    pool: entropy::Pool,
    words: u32,
    passphrase: bool,
    chain: Chain,
    /// An Electrum seed of this type (standard or segwit), not BIP39.
    electrum: Option<electrum::SeedType>,
}

struct Flow {
    call: u64,
    step: Step,
}

/// A file write, done in order by the writer thread, then answered
/// (`call` 0: a write of the signer's own, answered to nobody).
struct SaveJob {
    call: u64,
    path: std::path::PathBuf,
    data: Box<WalletData>,
    key: Option<gallium_store::Key32>,
    ok: Response,
    /// The signer waits for this write (see [`Device::write_shown`]): the
    /// result goes there, not straight to the app.
    shown: bool,
}

/// The answer to a file write: `ok`, or why it failed (a panic included,
/// so the writer lives on).
fn written(
    path: &std::path::Path,
    ok: Response,
    save: impl FnOnce() -> Result<(), gallium_store::StoreError>,
) -> Response {
    match caught(save) {
        Some(Ok(())) => ok,
        Some(Err(e)) => failed(format!("writing {}: {e}", path.display())),
        None => failed(format!("writing {}: failed unexpectedly", path.display())),
    }
}

fn spawn_writer(out: Outbox<Reply>) -> Sender<SaveJob> {
    let (tx, rx) = std::sync::mpsc::channel::<SaveJob>();
    std::thread::Builder::new()
        .name("wallet-writer".into())
        .spawn(move || {
            for j in rx {
                // A password change leaves no `.bak` under the old one.
                let save = if matches!(j.ok, Response::PasswordChanged { .. }) {
                    gallium_store::save_replacing
                } else {
                    gallium_store::save
                };
                let res = written(&j.path, j.ok, || save(&j.path, &j.data, j.key.as_ref()));
                if j.shown {
                    let call = j.call;
                    let _ = slint::invoke_from_event_loop(move || {
                        with_device(|d| match d.flow.take() {
                            Some(Flow {
                                call: c,
                                step: Step::Working(f),
                            }) if c == call => f(d, call, Box::new(res)),
                            other => {
                                d.flow = other;
                                d.reply(call, res);
                            }
                        })
                    });
                    continue;
                }
                if j.call == 0 {
                    if let Response::Error { message, .. } = res {
                        eprintln!("gallium-signer: {message}");
                    }
                    continue;
                }
                out.send(Reply::Response { id: j.call, res });
            }
        })
        .expect("spawn writer");
    tx
}

/// Every device and feature that can be turned off, and whether it is on.
fn switches() -> Response {
    Response::Switches {
        switches: crate::hw::switches()
            .into_iter()
            .map(|(id, name)| gallium_pipe::Switch {
                id: id.into(),
                name: name.into(),
                on: !crate::hw::is_off(id),
            })
            .collect(),
    }
}

fn failed(message: impl Into<String>) -> Response {
    Response::Error {
        code: ErrorCode::Failed,
        message: message.into(),
    }
}

thread_local! {
    static DEVICE: RefCell<Option<Device>> = const { RefCell::new(None) };
}

/// Runs `f` with the device, unless it is gone or already in use (a
/// callback fired from inside another one).
pub fn with_device(f: impl FnOnce(&mut Device)) {
    DEVICE.with(|d| {
        if let Ok(mut g) = d.try_borrow_mut()
            && let Some(dev) = g.as_mut()
        {
            f(dev);
        }
    });
}

pub fn install(d: Device) {
    DEVICE.with(|cell| *cell.borrow_mut() = Some(d));
}

pub struct Device {
    ui: SignerWindow,
    out: Outbox<Reply>,
    writer: Sender<SaveJob>,
    wallets: Wallets,
    app: String,
    flow: Option<Flow>,
    /// The first-run page about the security phrase is still up.
    phrase_intro: bool,
    /// After it, on Linux: whether a screen reader is used is being asked.
    reader_question: bool,
    /// A call's last page (done, failed, rejected) is up: ✓ or ✕ on it
    /// puts the signer away again.
    result_up: std::cell::Cell<bool>,
    /// A seed entered or made for the wallet wizard, until its wallet is
    /// created, the wizard closes, or another seed replaces it.
    held: Vec<(SeedId, HeldSeed)>,
    next_seed: SeedId,
    /// Steps an animated QR code on the screen (stopped by `show`).
    anim: RefCell<Option<slint::Timer>>,
}

/// What a wallet file without a password gives its finder.
fn file_warning(keys: FileKeys) -> &'static str {
    match keys {
        FileKeys::Enough => "Anyone who gets the file\ncan spend the coins.\n✓ to continue anyway.",
        FileKeys::Some { .. } => {
            "Anyone who gets the file\nhas the signing keys in it.\n✓ to continue anyway."
        }
        FileKeys::None => {
            "Anyone who gets the file\nsees your addresses\nand balances.\n✓ to continue anyway."
        }
    }
}

impl Device {
    pub fn new(
        ui: SignerWindow,
        out: Outbox<Reply>,
        wallets: Wallets,
        phrase: &str,
        new_phrase: bool,
    ) -> Device {
        ui.set_phrase(phrase.into());
        let d = Device {
            writer: spawn_writer(out.clone()),
            ui,
            out,
            wallets,
            app: String::new(),
            flow: None,
            phrase_intro: new_phrase,
            reader_question: false,
            result_up: Default::default(),
            held: Vec::new(),
            next_seed: 1,
            anim: RefCell::new(None),
        };
        if new_phrase {
            d.show(
                LED_WAITING,
                vec![text(
                    "SECURITY PHRASE",
                    &format!("◆ {phrase} ◆"),
                    "Your signer's security phrase.\nIt is on every password screen.\nMissing? Don't type.",
                )],
            );
        } else {
            d.idle();
        }
        d
    }

    fn show(&self, led: i32, pages: Vec<Page>) {
        self.result_up.set(false);
        self.anim.borrow_mut().take();
        self.ui.set_idle(false);
        self.ui.set_password(SharedString::new());
        self.ui.set_page(0);
        self.ui.set_pages(crate::spoken::pages(pages));
        self.ui.set_led(led);
        self.ui.set_bluetooth(false);
    }

    fn idle(&self) {
        let body = if self.app.is_empty() {
            "waiting for Gallium".to_string()
        } else {
            let names = self.wallets.names();
            let open = match names.len() {
                0 => "no wallet open".to_string(),
                n if n <= 4 => format!("open: {}", names.join(", ")),
                n => format!("{n} wallets open"),
            };
            format!("Connected to\n{}\n\n{open}", self.app)
        };
        let big = if self.app.is_empty() {
            "Starting"
        } else {
            "Ready"
        };
        self.ui.set_wallet(SharedString::new());
        self.show(LED_IDLE, vec![text("IDLE", big, &body)]);
        // Nothing to answer: the buttons rest.
        self.ui.set_idle(true);
    }

    fn reply(&self, id: u64, res: Response) {
        self.out.send(Reply::Response { id, res });
    }

    pub fn flush(&self) {
        self.out.flush(Duration::from_secs(2));
    }

    /// Shows the device (it starts hidden, and may be minimized) and
    /// gives it the focus.
    pub fn bring_to_front(&self) {
        let _ = self.ui.show();
        self.ui.window().set_minimized(false);
        use slint::winit_030::WinitWindowAccessor;
        self.ui.window().with_winit_window(|w| w.focus_window());
        #[cfg(target_os = "linux")]
        crate::front::ask(&self.ui);
    }

    /// Accepting a device's quirk, asked in the signer's Settings: only ✓
    /// does it, which no program can press through accessibility. A page of
    /// the signer's own (call 0: nobody is answered).
    pub fn ask_quirk(&mut self, id: &'static str) -> Result<(), &'static str> {
        if self.flow.is_some() || self.phrase_intro {
            return Err("Finish what the signer shows first.");
        }
        let Some((_, name, _)) = crate::hw::QUIRKS.iter().find(|q| q.0 == id) else {
            return Err("no such quirk");
        };
        let page = Page {
            big: (*name).into(),
            body: "Accept?\nSuch a card cannot\nprove it is the one\ntaking your PIN.".into(),
            ..page(TEXT, "TURN ON?")
        };
        self.pages(0, vec![page], move |d, _| {
            let shown = match crate::hw::set_quirk(id, true) {
                Ok(()) => result(true, "Done."),
                Err(e) => result(false, &format!("Not saved:\n{e}")),
            };
            d.show(LED_IDLE, vec![shown]);
            d.result_up.set(true);
            crate::settings::refresh();
        });
        self.bring_to_front();
        Ok(())
    }

    // -------------------------------------------------------- buttons

    pub fn confirmed(&mut self) {
        match self.flow.take() {
            Some(Flow {
                call,
                step: Step::Pages(then),
            }) => then(self, call),
            Some(Flow {
                call,
                step: Step::Entropy(e),
            }) => self.entropy_done(call, e),
            Some(f) => {
                let yes = matches!(&f.step, Step::Hardware(h) if h.only_yes);
                self.flow = Some(f);
                if yes {
                    self.chosen(0);
                }
            }
            None if self.phrase_intro && !self.reader_question && cfg!(target_os = "linux") => {
                self.reader_question = true;
                self.show(LED_WAITING, vec![reader_page()]);
            }
            // Also "yes": it stays on, as it is without an answer.
            None => {
                self.phrase_intro = false;
                self.reader_question = false;
                self.dismissed();
            }
        }
    }

    /// One of a driver's choices was picked.
    pub fn chosen(&mut self, i: usize) {
        if let Some(Flow {
            step: Step::Hardware(h),
            ..
        }) = &mut self.flow
            && let Some(tx) = h.choice.take()
        {
            let _ = tx.send(i);
            self.hw_working();
        }
    }

    pub fn rejected(&mut self) {
        match self.flow.take() {
            Some(Flow {
                step: Step::Working(f),
                call,
            }) => {
                // Cannot stop key derivation; keep waiting for it.
                self.flow = Some(Flow {
                    call,
                    step: Step::Working(f),
                });
            }
            // The signer's own question: nobody waits for an answer.
            Some(Flow { call: 0, .. }) => self.idle(),
            // ✕ while a new seed's words are asked back: see them again.
            Some(Flow {
                call,
                step: Step::Seed(s),
            }) if s.new_seed.is_some() => {
                let SeedStep {
                    new_seed,
                    passphrase,
                    chain,
                    ..
                } = *s;
                if let Some(m) = new_seed {
                    self.show_new_words(call, m, passphrase, chain);
                }
            }
            Some(Flow { call, step }) => {
                if let Step::Hardware(h) = &step {
                    // The driver gives up at its next read.
                    h.cancel.store(true, Ordering::Relaxed);
                }
                self.reply(
                    call,
                    Response::Error {
                        code: ErrorCode::Rejected,
                        message: "rejected on the signer".into(),
                    },
                );
                self.show(
                    LED_ALERT,
                    vec![result(false, "Rejected.\nNothing was done.")],
                );
                self.result_up.set(true);
            }
            None if self.reader_question => self.no_screen_reader(),
            None if self.phrase_intro => {}
            None => self.dismissed(),
        }
    }

    pub fn submit_password(&mut self, pw: Zeroizing<String>) {
        self.ui.set_password(SharedString::new());
        match self.flow.take() {
            Some(Flow {
                call,
                step: Step::Password(f),
            }) => f(self, call, pw),
            // A driver asked (PIN positions, passphrase, pairing code).
            Some(Flow {
                call,
                step: Step::Hardware(mut h),
            }) if h.answer.is_some() => {
                if let Some(tx) = h.answer.take() {
                    let _ = tx.send(pw);
                }
                let page = hw_page(h.name, &gallium_hw::Prompt::Working, &h.confirm);
                // A card on the reader is read again right away.
                let led = if h.nfc { LED_READING } else { LED_WAITING };
                self.flow = Some(Flow {
                    call,
                    step: Step::Hardware(h),
                });
                self.show(led, vec![page]);
            }
            other => self.flow = other,
        }
    }

    /// Ends a device call: answers it and shows the result.
    fn finish(&mut self, call: u64, res: Response, page: Option<Page>) {
        let ok = !matches!(res, Response::Error { .. });
        let shown = match (&res, page) {
            (_, Some(p)) => p,
            (Response::Error { message, .. }, None) => result(false, message),
            (_, None) => result(true, "Done."),
        };
        self.reply(call, res);
        self.flow = None;
        self.show(if ok { LED_IDLE } else { LED_ALERT }, vec![shown]);
        self.result_up.set(true);
    }

    /// Back to idle, and out of the way (behind Gallium) if a call's last
    /// page was being acknowledged: the next request brings it up again.
    /// "No" on the first run. This process was locked down with a way for
    /// screen readers: another one takes its place.
    fn no_screen_reader(&mut self) {
        self.phrase_intro = false;
        self.reader_question = false;
        if let Err(e) = crate::hw::set_on(crate::hw::SCREEN_READER, false) {
            return self.show(LED_ALERT, vec![result(false, &format!("Not saved:\n{e}"))]);
        }
        self.dismissed();
        // Never with a wallet open: it would close.
        if self.wallets.names().is_empty() {
            self.notify(gallium_pipe::Event::Restarting);
            crate::pipe::quit_soon();
        }
    }

    fn dismissed(&mut self) {
        let away = self.result_up.get();
        self.idle();
        if away {
            let _ = self.ui.hide();
            crate::focus::back_to_app();
        }
    }

    fn pages(
        &mut self,
        call: u64,
        pages: Vec<Page>,
        then: impl FnOnce(&mut Device, u64) + 'static,
    ) {
        self.show(LED_WAITING, pages);
        self.flow = Some(Flow {
            call,
            step: Step::Pages(Box::new(then)),
        });
    }

    fn ask_password(
        &mut self,
        call: u64,
        page: Page,
        then: impl FnOnce(&mut Device, u64, Zeroizing<String>) + 'static,
    ) {
        self.show(LED_WAITING, vec![page]);
        self.flow = Some(Flow {
            call,
            step: Step::Password(Box::new(then)),
        });
        self.bring_to_front();
    }

    /// Runs `job` on a worker thread, then `done` with its result here. If
    /// `job` panics, the call ends with an error instead.
    fn work<T: Send + 'static>(
        &mut self,
        call: u64,
        what: &str,
        job: impl FnOnce() -> T + Send + 'static,
        done: impl FnOnce(&mut Device, u64, T) + 'static,
    ) {
        self.show(LED_WAITING, vec![text("WORKING", "…", what)]);
        self.flow = Some(Flow {
            call,
            step: Step::Working(Box::new(move |d, call, r| {
                let r = *r.downcast::<T>().expect("work result type");
                done(d, call, r)
            })),
        });
        std::thread::spawn(move || {
            let r = caught(job).map(|r| Box::new(r) as Box<dyn Any + Send>);
            let _ = slint::invoke_from_event_loop(move || {
                with_device(|d| match d.flow.take() {
                    Some(Flow {
                        call,
                        step: Step::Working(f),
                    }) => match r {
                        Some(r) => f(d, call, r),
                        None => d.finish(call, failed(JOB_FAILED), None),
                    },
                    other => d.flow = other,
                })
            });
        });
    }

    /// Writes a wallet file for a device call, waits for it, then answers
    /// and shows `done`. If the write fails, says so and
    /// `what_now` (the change stays in memory for the next save).
    fn write_shown(&mut self, job: SaveJob, done: Page, what_now: &'static str) {
        let call = job.call;
        self.show(
            LED_WAITING,
            vec![text("WORKING", "…", "Writing the wallet file…")],
        );
        self.flow = Some(Flow {
            call,
            step: Step::Working(Box::new(move |d, call, r| {
                let res = *r.downcast::<Response>().expect("a write's answer");
                let page = if matches!(res, Response::Error { .. }) {
                    not_written(what_now)
                } else {
                    done
                };
                d.finish(call, res, Some(page));
            })),
        });
        if self.writer.send(SaveJob { shown: true, ..job }).is_err() {
            self.finish(call, failed("writer stopped"), Some(not_written(what_now)));
        }
    }

    // -------------------------------------------------------- calls

    pub fn handle(&mut self, call: Call) {
        let id = call.id;
        // An unencrypted file opens in the background: the device comes
        // up only for a password.
        if let Request::OpenWallet { file, .. } = &call.req
            && self.reopen_quietly(id, file)
        {
            return;
        }
        let device_call = matches!(
            call.req,
            Request::CreateWallet { .. }
                | Request::EnterSeed { .. }
                | Request::NewSeed { .. }
                | Request::EnterShares { .. }
                | Request::EnterKeys { .. }
                | Request::EnterBrain { .. }
                | Request::ReadSatscard { .. }
                | Request::SatscardKeys { .. }
                | Request::CreateFromKeys { .. }
                | Request::CreateEmptyKeys { .. }
                | Request::CreateMultisig { .. }
                | Request::SignHeld { .. }
                | Request::CreateFromSeed { .. }
                | Request::OpenKeyFile { .. }
                | Request::DeviceAccounts { .. }
                | Request::CreateWatchOnly { .. }
                | Request::AddWatch { .. }
                | Request::RemoveWatch { .. }
                | Request::OpenWallet { .. }
                | Request::RenameWallet { .. }
                | Request::DeleteWallet { .. }
                | Request::ChangePassword { .. }
                | Request::KeyFilePassword { .. }
                | Request::ShowSeed { .. }
                | Request::AddAccount { .. }
                | Request::ImportKeys { .. }
                | Request::NewKey { .. }
                | Request::SignMessage { .. }
                | Request::SignPsbt { .. }
                | Request::ShowAddress { .. }
                | Request::ExportKeys { .. }
                | Request::DeviceKey { .. }
                | Request::WalletSeed { .. }
                | Request::TestSigning { .. }
        ) || matches!(&call.req, Request::SetSwitch { id, on }
            if switch_needs_yes(id, *on))
            || matches!(&call.req, Request::ReadAccounts { seed, .. }
            if self.held_seed(*seed).is_ok_and(|h| h.device.is_some()));
        let is_lock = matches!(call.req, Request::LockWallet { .. });
        if device_call {
            self.phrase_intro = false;
            self.reader_question = false;
            // Whatever the request, it is answered on the device: bring it
            // up (it waits in the background otherwise).
            self.bring_to_front();
        }
        if device_call && self.flow.is_some() {
            self.reply(
                id,
                Response::Error {
                    code: ErrorCode::Busy,
                    message: "the signer is waiting for you on another request".into(),
                },
            );
            return;
        }
        if device_call {
            // Every screen of the request names its wallet.
            let name = match &call.req {
                Request::CreateWallet { name, .. }
                | Request::CreateWatchOnly { name, .. }
                | Request::CreateFromSeed { name, .. }
                | Request::CreateFromKeys { name, .. }
                | Request::CreateEmptyKeys { name, .. }
                | Request::CreateMultisig { name, .. } => name.clone(),
                Request::OpenWallet { file, .. }
                | Request::RenameWallet { file, .. }
                | Request::DeleteWallet { file } => self
                    .wallets
                    .find(file)
                    .map(|(_, h)| h.name)
                    .unwrap_or_default(),
                Request::ChangePassword { wallet }
                | Request::KeyFilePassword { wallet, .. }
                | Request::ShowSeed { wallet }
                | Request::AddAccount { wallet, .. }
                | Request::AddWatch { wallet, .. }
                | Request::RemoveWatch { wallet, .. }
                | Request::ImportKeys { wallet, .. }
                | Request::NewKey { wallet, .. }
                | Request::SignMessage { wallet, .. }
                | Request::SignPsbt { wallet, .. }
                | Request::ShowAddress { wallet, .. }
                | Request::ExportKeys { wallet, .. }
                | Request::TestSigning { wallet, .. }
                | Request::WalletSeed { wallet } => self
                    .wallets
                    .get(*wallet)
                    .map(|w| w.name().to_string())
                    .unwrap_or_default(),
                _ => String::new(),
            };
            self.ui.set_wallet(name.into());
        }
        let r: Result<(), String> = match call.req {
            Request::Hello { app, .. } => {
                self.app = app;
                if !self.phrase_intro {
                    self.idle();
                }
                self.reply(
                    id,
                    Response::Hello {
                        version: VERSION,
                        signer: SIGNER.into(),
                    },
                );
                Ok(())
            }
            Request::Ping { nonce } => {
                self.reply(id, Response::Pong { nonce });
                Ok(())
            }
            Request::Show => {
                self.bring_to_front();
                self.reply(id, Response::Shown);
                Ok(())
            }
            Request::Front { token } => {
                #[cfg(target_os = "linux")]
                crate::front::answered(token.as_deref());
                #[cfg(not(target_os = "linux"))]
                let _ = token;
                self.reply(id, Response::Shown);
                Ok(())
            }
            Request::ShowSettings => {
                crate::settings::open();
                self.reply(id, Response::Shown);
                Ok(())
            }
            Request::Switches => {
                self.reply(id, switches());
                Ok(())
            }
            // Taken on the reader thread (pipe.rs) before it gets here.
            Request::Radio { .. } => Ok(()),
            Request::SetSwitch { id: what, on } => self.set_switch(id, what, on),
            Request::ListWallets => {
                self.reply(
                    id,
                    Response::Wallets {
                        dir: self.wallets.dir().display().to_string(),
                        wallets: self.wallets.list(),
                    },
                );
                Ok(())
            }
            Request::SaveWallet { wallet, data } => self.save(id, wallet, *data),
            Request::CloseWallet { wallet } => self.wallets.close(wallet).map(|unused| {
                unused.into_iter().for_each(crate::hw::forget);
                self.held.retain(|(_, h)| h.wallet != Some(wallet));
                self.reply(id, Response::Closed);
                if self.flow.is_none() && !self.phrase_intro {
                    self.idle();
                }
            }),
            Request::LockWallet { wallet } => self.wallets.get_mut(wallet).map(|w| {
                w.lock();
                self.held.retain(|(_, h)| h.wallet != Some(wallet));
            }),
            Request::ListKeyFiles => {
                let files = crate::keyfiles::list(&self.wallets.key_dirs(), None);
                self.reply(id, Response::KeyFiles { files });
                Ok(())
            }
            Request::OpenKeyFile { id: file, network } => self.open_key_file(id, file, &network),
            Request::CreateWallet { name, dust } => self.create(id, name, dust),
            Request::EnterSeed {
                words,
                passphrase,
                network,
                electrum,
                hex,
            } => self.enter_seed(id, words, passphrase, &network, electrum, hex),
            Request::NewSeed {
                words,
                passphrase,
                network,
                electrum,
            } => self.new_seed(id, words, passphrase, &network, electrum.as_deref()),
            Request::CreateFromSeed {
                seed,
                name,
                accounts,
                dust,
                key_file,
            } => self.create_from_seed(id, seed, name, accounts, dust, key_file),
            Request::EnterShares {
                words,
                passphrase,
                network,
            } => self.enter_shares(id, words, passphrase, &network),
            Request::EnterKeys { network } => self.enter_keys(id, &network),
            Request::DeviceAccounts {
                device,
                network,
                exports,
                via,
            } if exports.is_empty() => self.device_accounts(id, &device, &network, via),
            Request::DeviceAccounts {
                device,
                network,
                exports,
                ..
            } => self.export_accounts(id, &device, &network, &exports),
            Request::EnterBrain { network } => self.enter_brain(id, &network),
            Request::ReadSatscard { network } => self.read_satscard(id, &network),
            Request::SatscardKeys {
                network,
                card,
                unseal,
            } => self.satscard_keys(id, &network, card, unseal),
            Request::CreateFromKeys {
                seed,
                name,
                keys,
                dust,
            } => self.create_from_keys(id, seed, name, keys, dust),
            Request::CreateEmptyKeys {
                name,
                network,
                dust,
            } => self.create_empty_keys(id, name, &network, dust),
            Request::ReadAccounts {
                seed,
                accounts,
                via,
            } => self.read_accounts(id, seed, &accounts, via),
            Request::SeedKey { seed, path } => self.held_seed(seed).and_then(|h| {
                let key = h.key_at(&path)?;
                self.reply(id, Response::SeedKey { key });
                Ok(())
            }),
            Request::CreateMultisig {
                name,
                network,
                descriptor,
                seeds,
                dust,
                devices,
                key_files,
            } => self.create_multisig(
                id, name, &network, descriptor, seeds, devices, key_files, dust,
            ),
            Request::DeviceKey {
                device,
                network,
                path,
                exports,
            } if exports.is_empty() => self.device_key(id, &device, &network, &path),
            Request::DeviceKey {
                device,
                network,
                path,
                exports,
            } => self.export_key(id, &device, &network, &path, &exports),
            Request::WalletSeed { wallet } => self.wallet_seed(id, wallet),
            Request::SignHeld { seed, psbt, to } => self.sign_held(id, seed, psbt, to),
            Request::ForgetSeed { seed } => {
                self.held.retain(|(id, _)| *id != seed);
                self.reply(id, Response::SeedForgotten);
                Ok(())
            }
            Request::CreateWatchOnly {
                name,
                network,
                items,
                script_type,
                dust,
            } => self.create_watch_only(id, name, network, items, script_type, dust),
            Request::AddWatch {
                wallet,
                items,
                script_type,
            } => self.add_watch(id, wallet, items, script_type),
            Request::RemoveWatch { wallet, address } => self.remove_watch(id, wallet, address),
            Request::OpenWallet { file, .. } => self.open(id, file),
            Request::RenameWallet { file, name } => self.rename(id, file, name),
            Request::DeleteWallet { file } => self.delete(id, file),
            Request::ChangePassword { wallet } => self.change_password(id, wallet),
            Request::KeyFilePassword { wallet, key } => self.key_file_password(id, wallet, key),
            Request::ShowSeed { wallet } => self.show_seed(id, wallet),
            Request::AddAccount {
                wallet,
                script_type,
                account,
                path,
            } => self.add_account(id, wallet, script_type, account, path),
            Request::NewKey {
                wallet,
                script_type,
            } => self.new_key(id, wallet, &script_type),
            Request::ImportKeys {
                wallet,
                keys,
                script_types,
            } => self.import_keys(id, wallet, keys, script_types),
            Request::SignMessage {
                wallet,
                address,
                message,
            } => self.sign_message(id, wallet, address, message),
            Request::SignPsbt { wallet, psbt, key } => self.sign_psbt(id, wallet, psbt, key),
            Request::ShowAddress {
                wallet,
                address,
                on_device,
                key,
            } => self.show_address(id, wallet, address, on_device, key),
            Request::TestSigning { wallet, key } => self.test_signing(id, wallet, key),
            Request::ExportKeys { wallet, addresses } => self.export_keys(id, wallet, addresses),
        };
        match r {
            Err(e) => {
                self.reply(id, failed(e));
                if device_call && self.flow.is_none() && !self.phrase_intro {
                    self.idle();
                }
            }
            Ok(()) if is_lock => self.reply(id, Response::Locked),
            Ok(()) => {}
        }
    }

    fn save(&mut self, call: u64, wallet: WalletId, data: WalletData) -> Result<(), String> {
        let w = self.wallets.get_mut(wallet)?;
        w.update(data)?;
        let job = SaveJob {
            call,
            path: w.path.clone(),
            data: Box::new(w.file_data()?),
            key: w.key.clone(),
            ok: Response::Saved,
            shown: false,
        };
        self.writer
            .send(job)
            .map_err(|_| "writer stopped".to_string())
    }

    fn opened(&mut self, call: u64, w: OpenWallet, done: &str) {
        let (file, encrypted, name) = (w.file.clone(), w.encrypted(), w.name().to_string());
        let data = Box::new(w.public().clone());
        let wallet = self.wallets.insert(w);
        let res = Response::Opened {
            wallet,
            file,
            encrypted,
            data,
        };
        self.finish(call, res, Some(result(true, &format!("{done}\n{name}"))));
    }

    // ---- create

    // ---- seed entry

    /// Typing a seed in: random order, decoys, completions (see
    /// `seed_entry`). The seed is kept for `CreateFromSeed`; the answer
    /// has its fingerprint and the standard accounts' xpubs.
    fn enter_seed(
        &mut self,
        call: u64,
        words: u32,
        passphrase: bool,
        network: &str,
        electrum: bool,
        hex: bool,
    ) -> Result<(), String> {
        if hex && !(electrum && matches!(words, 12 | 24)) {
            return Err("hex digits are for an old Electrum seed of 12 or 24 words".into());
        }
        if hex && passphrase {
            return Err("an old Electrum seed has no passphrase (seed extension)".into());
        }
        if electrum && !ELECTRUM_WORDS.contains(&words) {
            return Err(format!(
                "{words} words: an Electrum seed has 12 or 13 (2.x), 12 or 24 (1.x), or 24 or 25 (2FA before 2.7)"
            ));
        }
        if !electrum && ![12, 15, 18, 21, 24].contains(&words) {
            return Err(format!("{words} words: a seed has 12, 15, 18, 21 or 24"));
        }
        let chain = Chain::parse(network).ok_or_else(|| format!("unknown network {network}"))?;
        self.room_to_hold()?;
        let intro = text(
            if electrum {
                "IMPORT ELECTRUM SEED"
            } else {
                "IMPORT SEED"
            },
            &if hex {
                format!("{} hex digits", hex_digits(words))
            } else {
                format!("{words} words")
            },
            if hex {
                "Asked four at a time in a random order, with decoys mixed in. Type them, or click them in on the keyboard below."
            } else {
                "Asked in a random order, with decoy words mixed in. Type them, or click them in on the keyboard below."
            },
        );
        self.bring_to_front();
        self.pages(call, vec![intro], move |d, call| {
            let entry = if hex {
                SeedEntry::hex(hex_digits(words))
            } else if electrum {
                SeedEntry::electrum(words as usize)
            } else {
                SeedEntry::new(words as usize)
            };
            d.ui.set_layout(entry.layout(false));
            d.flow = Some(Flow {
                call,
                step: Step::Seed(Box::new(SeedStep {
                    entry,
                    passphrase,
                    chain,
                    shuffled: false,
                    new_seed: None,
                    shares: None,
                    electrum,
                })),
            });
            d.show_seed_entry("", "");
        });
        Ok(())
    }

    fn seed_step(&self) -> Option<&SeedStep> {
        match &self.flow {
            Some(Flow {
                step: Step::Seed(s),
                ..
            }) => Some(s),
            _ => None,
        }
    }

    fn show_seed_entry(&mut self, typed: &str, error: &str) {
        let page = match &self.flow {
            Some(Flow {
                step: Step::Choice(c),
                ..
            }) => Some(Page {
                groups: ModelRc::new(VecModel::from(
                    c.options
                        .iter()
                        .map(|o| SharedString::from(*o))
                        .collect::<Vec<_>>(),
                )),
                unit: error.into(),
                ..c.page.clone()
            }),
            _ => self.seed_step().and_then(|s| s.entry.page(typed, error)),
        };
        let Some(page) = page else {
            return;
        };
        self.ui.set_page(0);
        self.ui.set_pages(crate::spoken::pages(vec![page]));
        self.ui.set_led(LED_WAITING);
    }

    /// The word field changed: new completions.
    pub fn seed_edited(&mut self, typed: &str) {
        self.show_seed_entry(typed, "");
    }

    /// A word (or a decoy) entered, or a choice's answer.
    pub fn seed_entered(&mut self, typed: &str) {
        if let Some(Flow {
            step: Step::Choice(c),
            ..
        }) = &self.flow
        {
            let t = typed.trim().to_lowercase();
            let Some(i) = c.options.iter().position(|o| *o == t) else {
                return self.show_seed_entry(typed, "pick one of those below");
            };
            let Some(Flow {
                call,
                step: Step::Choice(c),
            }) = self.flow.take()
            else {
                return;
            };
            self.ui.set_word(SharedString::new());
            return (c.then)(self, call, i);
        }
        let r = match &mut self.flow {
            Some(Flow {
                step: Step::Seed(s),
                ..
            }) => s.entry.enter(typed),
            _ => return,
        };
        match r {
            Err(why) => self.show_seed_entry(typed, why),
            Ok(()) => {
                self.ui.set_word(SharedString::new());
                if self
                    .seed_step()
                    .is_some_and(|s| s.entry.current().is_some())
                {
                    self.show_seed_entry("", "");
                } else {
                    self.seed_complete();
                }
            }
        }
    }

    /// A key of the signer's keyboard while a seed is typed; false when
    /// no seed is being typed.
    pub fn seed_key(&mut self, k: &str) -> bool {
        let choice = matches!(
            &self.flow,
            Some(Flow {
                step: Step::Choice(_),
                ..
            })
        );
        if self.seed_step().is_none() && !choice {
            return false;
        }
        let mut w = Zeroizing::new(self.ui.get_word().to_string());
        match k {
            "⇄" => {
                if let Some(Flow {
                    step: Step::Seed(s),
                    ..
                }) = &mut self.flow
                {
                    s.shuffled = !s.shuffled;
                    self.ui.set_layout(s.entry.layout(s.shuffled));
                }
                return true;
            }
            "⌫" => {
                w.pop();
            }
            "⏎" => {
                self.seed_entered(&w);
                return true;
            }
            c => w.push_str(c),
        }
        self.ui.set_word(w.as_str().into());
        self.seed_edited(&w);
        true
    }

    /// Every word is in: check the checksum, ask for the passphrase.
    fn seed_complete(&mut self) {
        let Some(Flow {
            call,
            step: Step::Seed(s),
        }) = self.flow.take()
        else {
            return;
        };
        let SeedStep {
            entry,
            passphrase,
            chain,
            new_seed,
            shares,
            electrum,
            ..
        } = *s;
        if let Some(sh) = shares {
            return self.share_complete(call, entry, *sh, passphrase, chain);
        }
        if let Some(m) = new_seed {
            // Every word asked back was right.
            return self.after_words(call, m, passphrase, chain, false);
        }
        if let Some(hex) = entry.hex_digits() {
            return self.hex_complete(call, &hex, chain);
        }
        if electrum {
            return self.electrum_complete(call, entry, passphrase, chain);
        }
        let Some(m) = entry.mnemonic() else {
            self.finish(
                call,
                failed("the checksum does not match: a word is wrong or in the wrong place"),
                Some(result(
                    false,
                    "Checksum wrong:\na word is wrong or\nin the wrong place.",
                )),
            );
            return;
        };
        self.after_words(call, Words::Bip39(m), passphrase, chain, true);
    }

    /// The words of an Electrum seed are in: its type from the words; a
    /// phrase that is valid BIP39 too is asked about.
    fn electrum_complete(&mut self, call: u64, entry: SeedEntry, passphrase: bool, chain: Chain) {
        let Some(words) = entry.words() else {
            return self.finish(call, failed("the words are not all in"), None);
        };
        let phrase = Zeroizing::new(words.join(" "));
        let bip39 = bip39::Mnemonic::parse_in(bip39::Language::English, phrase.as_str()).ok();
        match (electrum::seed_type(&phrase), bip39) {
            (None, None) => self.finish(
                call,
                failed("not an Electrum seed, nor BIP39: a word is wrong or in the wrong place"),
                Some(result(
                    false,
                    "Not an Electrum seed:\na word is wrong or\nin the wrong place.",
                )),
            ),
            (None, Some(m)) => self.after_words(call, Words::Bip39(m), passphrase, chain, true),
            (Some(t), None) => self.electrum_words(call, phrase, t, passphrase, chain),
            (Some(t), Some(m)) => {
                let page = Page {
                    big: "Electrum or BIP39?".into(),
                    body: format!(
                        "These words are both an {} and a BIP39 seed: each gives other keys. Pick electrum or bip39.",
                        t.label()
                    )
                    .into(),
                    ..page(seed_entry::ENTRY, "WHICH SEED?")
                };
                self.choose(call, page, &["electrum", "bip39"], move |d, call, i| {
                    if i == 0 {
                        d.electrum_words(call, phrase, t, passphrase, chain)
                    } else {
                        d.after_words(call, Words::Bip39(m), passphrase, chain, true)
                    }
                });
            }
        }
    }

    /// An old Electrum seed's hex digits are in. Hex has no checksum, so
    /// they are shown to compare; then the seed goes on as its words.
    fn hex_complete(&mut self, call: u64, hex: &str, chain: Chain) {
        let Some(words) = electrum::mn_encode(hex) else {
            return self.finish(call, failed("not an old Electrum seed"), None);
        };
        let n = words.len();
        let phrase = Zeroizing::new(words.join(" "));
        self.pages(call, hex_pages(hex, n), move |d, call| {
            d.electrum_words(call, phrase, electrum::SeedType::Old, false, chain)
        });
    }

    fn electrum_words(
        &mut self,
        call: u64,
        phrase: Zeroizing<String>,
        t: electrum::SeedType,
        passphrase: bool,
        chain: Chain,
    ) {
        if electrum::account(t).is_none() && t != electrum::SeedType::Old {
            return self.finish(
                call,
                failed(format!("{}: not supported yet", t.label())),
                None,
            );
        }
        if passphrase && !electrum::can_have_passphrase(&phrase) {
            return self.finish(
                call,
                failed(format!(
                    "an {} has no passphrase (seed extension): enter it without one",
                    t.label()
                )),
                None,
            );
        }
        if t == electrum::SeedType::Old {
            return self.pages(call, vec![legacy_page()], move |d, call| {
                d.after_words(call, Words::Electrum(phrase), passphrase, chain, true)
            });
        }
        self.after_words(call, Words::Electrum(phrase), passphrase, chain, true);
    }

    /// Asks for one of `options` (clicked, or typed): `then` gets its
    /// index.
    fn choose(
        &mut self,
        call: u64,
        page: Page,
        options: &[&'static str],
        then: impl FnOnce(&mut Device, u64, usize) + 'static,
    ) {
        self.flow = Some(Flow {
            call,
            step: Step::Choice(Box::new(ChoiceStep {
                page,
                options: options.to_vec(),
                then: Box::new(then),
            })),
        });
        self.ui.set_word(SharedString::new());
        self.ui.set_layout(seed_entry::layout_model(false));
        self.show_seed_entry("", "");
        self.bring_to_front();
    }

    /// The words are in (typed, or new and checked): the passphrase if
    /// any, then the seed is kept.
    fn after_words(&mut self, call: u64, m: Words, passphrase: bool, chain: Chain, typed: bool) {
        if passphrase {
            self.seed_passphrase(call, m, chain, typed, None);
        } else {
            self.keep_seed(call, m, Zeroizing::new(String::new()), chain, typed);
        }
    }

    fn seed_passphrase(
        &mut self,
        call: u64,
        m: Words,
        chain: Chain,
        typed: bool,
        error: Option<&str>,
    ) {
        let body = match (&m, typed) {
            (Words::Electrum(_), true) => {
                "Type the seed's extension (Electrum's passphrase). A different one opens a different, empty wallet."
            }
            (Words::Electrum(_), false) => {
                "Choose the seed's extension (Electrum's passphrase). Without it the words open a different, empty wallet: store it apart from them."
            }
            (_, true) => {
                "Type the seed's passphrase. A different one opens a different, empty wallet."
            }
            (_, false) => {
                "Choose the passphrase. Without it the words open a different, empty wallet: store it apart from them."
            }
        };
        let page = password("PASSPHRASE", body, error);
        self.ask_password(call, page, move |d, call, first| {
            if first.is_empty() {
                return d.seed_passphrase(
                    call,
                    m,
                    chain,
                    typed,
                    Some("empty: ✕ to cancel instead"),
                );
            }
            let page = password("PASSPHRASE", "Type it again.", None);
            d.ask_password(call, page, move |d, call, again| {
                if *first == *again {
                    d.keep_seed(call, m, first, chain, typed);
                } else {
                    d.seed_passphrase(call, m, chain, typed, Some("the two did not match"));
                }
            });
        });
    }

    /// Derives the master key (PBKDF2, off the UI thread), keeps the seed
    /// and answers with its fingerprint (and, for a typed seed, the
    /// accounts to look up: the standard ones, or an Electrum seed's).
    fn keep_seed(
        &mut self,
        call: u64,
        m: Words,
        passphrase: Zeroizing<String>,
        chain: Chain,
        typed: bool,
    ) {
        self.work(
            call,
            "deriving the master key",
            move || {
                let held = match &m {
                    Words::Bip39(m) => HeldSeed::new(m, passphrase.as_str(), chain)?,
                    Words::Electrum(phrase) => {
                        HeldSeed::electrum(phrase, passphrase.as_str(), chain)?
                    }
                };
                let keys = if held.seed_type.is_some() {
                    held.electrum_account_keys()?
                } else if typed {
                    held.account_keys(LOOKUP_ACCOUNTS)?
                } else {
                    Vec::new()
                };
                Ok::<_, String>((held, keys))
            },
            move |d, call, r| match r {
                Ok((held, accounts)) => {
                    let (fingerprint, passphrase) = (held.fingerprint.clone(), held.passphrase);
                    let kind = held.seed_type;
                    let seed = d.hold(held);
                    let body = match (kind, typed) {
                        (Some(t), true) => format!(
                            "{} checked.\nfingerprint {fingerprint}\n\nGallium looks up\nits account now.",
                            t.label()
                        ),
                        (Some(t), false) => format!(
                            "New {} ready.\nfingerprint {fingerprint}\n\nName the wallet\nin Gallium.",
                            t.label()
                        ),
                        (None, true) => format!(
                            "Seed checked.\nfingerprint {fingerprint}\n\nGallium looks up\nits accounts now."
                        ),
                        (None, false) => format!(
                            "New seed ready.\nfingerprint {fingerprint}\n\nName the wallet\nin Gallium."
                        ),
                    };
                    d.finish(
                        call,
                        Response::SeedReady {
                            seed,
                            fingerprint,
                            passphrase,
                            accounts,
                            electrum: kind.map(|t| t.name().to_string()),
                            asks_passphrase: None,
                        },
                        Some(result(true, &body)),
                    )
                }
                Err(e) => d.finish(call, failed(e), None),
            },
        );
    }

    // ---- new seed

    /// A new seed: randomness from the user mixed with the computer's
    /// (see `entropy`), then the words, then some of them asked back.
    fn new_seed(
        &mut self,
        call: u64,
        words: u32,
        passphrase: bool,
        network: &str,
        electrum: Option<&str>,
    ) -> Result<(), String> {
        let electrum = electrum
            .map(|t| {
                electrum::SeedType::parse(t)
                    .filter(|t| electrum::account(*t).is_some())
                    .ok_or_else(|| format!("{t}: a new Electrum seed is standard or segwit"))
            })
            .transpose()?;
        if electrum.is_none() && ![12, 15, 18, 21, 24].contains(&words) {
            return Err(format!("{words} words: a seed has 12, 15, 18, 21 or 24"));
        }
        let chain = Chain::parse(network).ok_or_else(|| format!("unknown network {network}"))?;
        self.room_to_hold()?;
        let what = match electrum {
            Some(t) => t.label().to_string(),
            None => format!("{words} words"),
        };
        let intro = text(
            "NEW SEED",
            &what,
            "First, some randomness from you:\nmove the mouse over the pad\nand type random keys.\n\nIt is mixed with the computer's\nown randomness.",
        );
        self.bring_to_front();
        self.pages(call, vec![intro], move |d, call| {
            d.flow = Some(Flow {
                call,
                step: Step::Entropy(Box::new(EntropyStep {
                    pool: entropy::Pool::new(),
                    words,
                    passphrase,
                    chain,
                    electrum,
                })),
            });
            d.ui.set_layout(seed_entry::layout_model(false));
            d.show_entropy();
        });
        Ok(())
    }

    fn entropy_step(&mut self) -> Option<&mut EntropyStep> {
        match &mut self.flow {
            Some(Flow {
                step: Step::Entropy(e),
                ..
            }) => Some(e),
            _ => None,
        }
    }

    fn show_entropy(&mut self) {
        let Some(e) = self.entropy_step() else { return };
        let (m, k) = e.pool.progress();
        let done = e.pool.done();
        let body = if done {
            "Enough. ✓ to make the seed\n(or keep going: it does no harm)."
        } else {
            match (m >= 1.0, k >= 1.0) {
                (false, false) => "Move the mouse over the pad\nand type random keys.",
                (true, false) => "Now type random keys:\nhere, or on the keyboard below.",
                _ => "Now move the mouse\nover the pad.",
            }
        };
        let p = Page {
            big: format!("{}%", ((m + k) * 50.0).round() as u32).into(),
            body: body.into(),
            tone: if done { 1 } else { 0 },
            ..page(ENTROPY, "RANDOMNESS")
        };
        self.ui.set_entropy_mouse(m);
        self.ui.set_entropy_keys(k);
        self.ui.set_page(0);
        self.ui.set_pages(crate::spoken::pages(vec![p]));
        self.ui.set_led(LED_WAITING);
    }

    /// The pointer moved over the randomness pad.
    pub fn entropy_mouse(&mut self, x: f32, y: f32) {
        let Some(e) = self.entropy_step() else { return };
        let before = e.pool.progress();
        e.pool.mouse(x, y);
        if e.pool.progress() != before {
            self.show_entropy();
        }
    }

    /// A key while randomness is collected; false when it is not.
    pub fn entropy_key(&mut self, k: &str) -> bool {
        let Some(e) = self.entropy_step() else {
            return false;
        };
        e.pool.key(k);
        self.show_entropy();
        true
    }

    /// ✓ on the randomness screen: the seed, if there is enough.
    fn entropy_done(&mut self, call: u64, e: Box<EntropyStep>) {
        if !e.pool.done() {
            self.flow = Some(Flow {
                call,
                step: Step::Entropy(e),
            });
            return;
        }
        let EntropyStep {
            pool,
            words,
            passphrase,
            chain,
            electrum,
        } = *e;
        let m = match electrum {
            // Electrum's way: counting up from 132 random bits to the
            // first phrase of the type; drawn from the mixed key.
            Some(t) => pool.entropy(32).and_then(|key| {
                let mut fill = entropy::stream(key);
                electrum::make_seed(t, &mut fill)
                    .map(Words::Electrum)
                    .ok_or_else(|| format!("{}: cannot be made", t.label()))
            }),
            None => pool.entropy(words as usize * 4 / 3).and_then(|bytes| {
                bip39::Mnemonic::from_entropy(&bytes)
                    .map(Words::Bip39)
                    .map_err(|e| e.to_string())
            }),
        };
        match m {
            Ok(m) => self.show_new_words(call, m, passphrase, chain),
            Err(e) => self.finish(call, failed(e), None),
        }
    }

    /// A new seed's words, one per page; then some are asked back.
    fn show_new_words(&mut self, call: u64, m: Words, passphrase: bool, chain: Chain) {
        let words: Zeroizing<Vec<String>> = Zeroizing::new(match &m {
            Words::Bip39(m) => m.words().map(String::from).collect(),
            Words::Electrum(phrase) => phrase.split(' ').map(String::from).collect(),
        });
        let n = words.len();
        let mut pages = vec![warn(text(
            "BACKUP",
            "Write the words down",
            "On paper, in order, and check\nevery letter. No photos.\nMake sure nobody can see\nthe screen.",
        ))];
        if let Words::Electrum(phrase) = &m
            && let Some(t) = electrum::seed_type(phrase)
        {
            pages.push(warn(text(
                "ELECTRUM",
                t.label(),
                "Write \"Electrum seed\" next to\nthe words: restored as BIP39\nthey give other keys.",
            )));
        }
        for (i, w) in words.iter().enumerate() {
            pages.push(Page {
                big: w.as_str().into(),
                body: "write it down · never type it\ninto a computer".into(),
                ..page(WORD, &format!("WORD {} OF {n}", i + 1))
            });
        }
        pages.push(text(
            "CHECK",
            &format!("{QUIZ_WORDS} words back"),
            "Next, type some of the words\nfrom your paper.\n✕ shows them again.",
        ));
        self.pages(call, pages, move |d, call| {
            let refs: Vec<&str> = words.iter().map(String::as_str).collect();
            let Some(entry) = SeedEntry::quiz(&refs, QUIZ_WORDS) else {
                return d.finish(call, failed("not a word-list seed"), None);
            };
            d.flow = Some(Flow {
                call,
                step: Step::Seed(Box::new(SeedStep {
                    entry,
                    passphrase,
                    chain,
                    shuffled: false,
                    new_seed: Some(m),
                    shares: None,
                    electrum: false,
                })),
            });
            d.ui.set_word(SharedString::new());
            d.ui.set_layout(seed_entry::layout_model(false));
            d.show_seed_entry("", "");
        });
    }

    // ---- kept seeds and keys

    fn room_to_hold(&self) -> Result<(), String> {
        if self.held.len() >= MAX_HELD {
            return Err(format!(
                "the signer keeps {MAX_HELD} seeds at most: close the wizard to forget them"
            ));
        }
        Ok(())
    }

    /// Keeps a seed (or keys) for the wizard; returns its number.
    fn hold(&mut self, h: HeldSeed) -> SeedId {
        let id = self.next_seed;
        self.next_seed += 1;
        if self.held.len() >= MAX_HELD {
            self.held.remove(0);
        }
        self.held.push((id, h));
        id
    }

    fn held_seed(&self, seed: SeedId) -> Result<&HeldSeed, String> {
        self.held
            .iter()
            .find(|(id, _)| *id == seed)
            .map(|(_, h)| h)
            .ok_or_else(|| "the signer no longer has this seed: enter it again".into())
    }

    /// A kept seed that may be used for anything: not one of an open
    /// wallet, kept for a multisig only (that wallet's limits and log
    /// would not see what it signs).
    fn free_seed(&self, seed: SeedId) -> Result<&HeldSeed, String> {
        let h = self.held_seed(seed)?;
        if h.wallet.is_some() {
            return Err("this seed was kept for a multisig only".into());
        }
        Ok(h)
    }

    /// Keeps an open wallet's seed as a key for a new multisig.
    fn wallet_seed(&mut self, call: u64, wallet: WalletId) -> Result<(), String> {
        self.room_to_hold()?;
        let w = self.wallets.get(wallet)?;
        HeldSeed::check_wallet(&w.wallet()?)?;
        let page = text(
            "MULTISIG KEY",
            w.name(),
            "Gallium asks to use this\nwallet's seed as a key of\na new multisig.\nThe wallet stays as it is.",
        );
        self.bring_to_front();
        self.pages(call, vec![page], move |d, call| {
            let r = d.unlocked(call, wallet, "Unlock to use the seed of", move |d, call| {
                let held = d
                    .wallets
                    .get(wallet)
                    .and_then(|w| HeldSeed::from_wallet(wallet, w));
                match held {
                    Ok(held) => {
                        let fingerprint = held.fingerprint.clone();
                        let body = format!("Key [{fingerprint}] is ready\nfor the multisig.");
                        let seed = d.hold(held);
                        d.finish(
                            call,
                            Response::SeedReady {
                                seed,
                                fingerprint,
                                passphrase: false,
                                accounts: Vec::new(),
                                electrum: None,
                                asks_passphrase: None,
                            },
                            Some(result(true, &body)),
                        )
                    }
                    Err(e) => d.finish(call, failed(e), None),
                }
            });
            if let Err(e) = r {
                d.finish(call, failed(e), None);
            }
        });
        Ok(())
    }

    // ---- SLIP-39 shares

    /// Shamir shares typed in one after another (each like a seed: random
    /// order, decoys), until there are enough.
    fn enter_shares(
        &mut self,
        call: u64,
        words: u32,
        passphrase: bool,
        network: &str,
    ) -> Result<(), String> {
        if words != 20 && words != 33 {
            return Err(format!("{words} words: a share has 20 or 33"));
        }
        let chain = Chain::parse(network).ok_or_else(|| format!("unknown network {network}"))?;
        self.room_to_hold()?;
        let intro = text(
            "SHAMIR BACKUP",
            &format!("{words}-word shares"),
            "Type one share, then the next,\nuntil there are enough.\nRandom order and decoys,\nlike seed words.",
        );
        self.bring_to_front();
        let shares = Shares {
            collector: slip39::Collector::default(),
            words: words as usize,
        };
        self.pages(call, vec![intro], move |d, call| {
            d.next_share(call, shares, passphrase, chain)
        });
        Ok(())
    }

    fn next_share(&mut self, call: u64, shares: Shares, passphrase: bool, chain: Chain) {
        let n = shares.collector.count() + 1;
        self.flow = Some(Flow {
            call,
            step: Step::Seed(Box::new(SeedStep {
                entry: SeedEntry::share(shares.words, n),
                passphrase,
                chain,
                shuffled: false,
                new_seed: None,
                shares: Some(Box::new(shares)),
                electrum: false,
            })),
        });
        self.ui.set_word(SharedString::new());
        self.ui.set_layout(seed_entry::layout_model(false));
        self.show_seed_entry("", "");
    }

    /// A share's words are in: check it, then the next share or the seed.
    fn share_complete(
        &mut self,
        call: u64,
        entry: SeedEntry,
        mut shares: Shares,
        passphrase: bool,
        chain: Chain,
    ) {
        let words = entry.words().unwrap_or_default();
        let added = slip39::parse_share(&words).and_then(|s| shares.collector.add(s));
        drop(words);
        match added {
            Err(e) => {
                let p = warn(text(
                    "SHARE REFUSED",
                    "Not taken",
                    &format!("{e}.\n✓ to type it again."),
                ));
                self.pages(call, vec![p], move |d, call| {
                    d.next_share(call, shares, passphrase, chain)
                });
            }
            Ok(progress) if !progress.complete() => {
                let p = text(
                    "SHARE IN",
                    &format!("{} so far", shares.collector.count()),
                    &format!("{}\n\n✓ for the next share.", progress.describe()),
                );
                self.pages(call, vec![p], move |d, call| {
                    d.next_share(call, shares, passphrase, chain)
                });
            }
            Ok(_) => {
                if passphrase {
                    self.share_passphrase(call, shares, chain, None);
                } else {
                    self.keep_shares(call, shares, Zeroizing::new(String::new()), chain);
                }
            }
        }
    }

    fn share_passphrase(&mut self, call: u64, shares: Shares, chain: Chain, error: Option<String>) {
        let page = password(
            "PASSPHRASE",
            "Type the backup's passphrase. A different one opens a different, empty wallet.",
            error.as_deref(),
        );
        self.ask_password(call, page, move |d, call, pw| {
            if pw.is_empty() {
                let e = "empty: ✕ to cancel instead".to_string();
                return d.share_passphrase(call, shares, chain, Some(e));
            }
            if let Err(e) = slip39::check_passphrase(&pw) {
                return d.share_passphrase(call, shares, chain, Some(e));
            }
            d.keep_shares(call, shares, pw, chain);
        });
    }

    /// Combines the shares (PBKDF2, off the UI thread) and keeps the seed.
    fn keep_shares(&mut self, call: u64, shares: Shares, pw: Zeroizing<String>, chain: Chain) {
        self.work(
            call,
            "combining the shares",
            move || {
                let secret = shares.collector.master_secret(&pw)?;
                let held = HeldSeed::from_master_secret(&secret, !pw.is_empty(), chain)?;
                let keys = held.account_keys(LOOKUP_ACCOUNTS)?;
                Ok::<_, String>((held, keys))
            },
            move |d, call, r| match r {
                Ok((held, accounts)) => {
                    let (fingerprint, passphrase) = (held.fingerprint.clone(), held.passphrase);
                    let seed = d.hold(held);
                    d.finish(
                        call,
                        Response::SeedReady {
                            seed,
                            fingerprint: fingerprint.clone(),
                            passphrase,
                            accounts,
                            electrum: None,
                            asks_passphrase: None,
                        },
                        Some(result(
                            true,
                            &format!(
                                "Shares combined.\nfingerprint {fingerprint}\n\nGallium looks up\nits accounts now."
                            ),
                        )),
                    )
                }
                Err(e) => d.finish(call, failed(e), None),
            },
        );
    }

    // ---- private keys

    /// WIF keys, one per password-style page (pasted or typed; never
    /// shown). An empty one ends the list.
    fn enter_keys(&mut self, call: u64, network: &str) -> Result<(), String> {
        let chain = Chain::parse(network).ok_or_else(|| format!("unknown network {network}"))?;
        self.room_to_hold()?;
        self.bring_to_front();
        self.ask_key(
            call,
            chain,
            Vec::new(),
            None,
            Box::new(move |d, call, keys| d.keys_done(call, chain, keys)),
        );
        Ok(())
    }

    fn ask_key(
        &mut self,
        call: u64,
        chain: Chain,
        keys: Vec<bitcoin::PrivateKey>,
        error: Option<String>,
        done: KeysDone,
    ) {
        let n = keys.len();
        let body = if n == 0 {
            "Paste or type a private key\n(WIF: 5…, K…, L…; c… or 9…\non test networks)."
        } else {
            "The next key, or nothing\nand ✓ when all are in."
        };
        let page = password(&format!("PRIVATE KEY {}", n + 1), body, None);
        let page = Page {
            unit: error.unwrap_or_default().into(),
            ..page
        };
        self.ask_password(call, page, move |d, call, wif| {
            let mut keys = keys;
            if wif.trim().is_empty() {
                if keys.is_empty() {
                    let e = Some("no key yet: ✕ to cancel".into());
                    return d.ask_key(call, chain, keys, e, done);
                }
                return done(d, call, keys);
            }
            let secp = bitcoin::secp256k1::Secp256k1::new();
            match bitcoin::PrivateKey::from_wif(wif.trim()) {
                Err(_) => {
                    let e = Some("not a private key (WIF)".into());
                    d.ask_key(call, chain, keys, e, done)
                }
                Ok(k) if k.network != chain.network().into() => {
                    let e = Some(format!("a key for another network than {}", chain.name()));
                    d.ask_key(call, chain, keys, e, done)
                }
                Ok(k)
                    if keys
                        .iter()
                        .any(|o| o.public_key(&secp) == k.public_key(&secp)) =>
                {
                    let e = Some("this key is in already".into());
                    d.ask_key(call, chain, keys, e, done)
                }
                Ok(_) if keys.len() >= gallium_pipe::MAX_KEYS => done(d, call, keys),
                Ok(k) => {
                    keys.push(k);
                    d.ask_key(call, chain, keys, None, done)
                }
            }
        });
    }

    fn keys_done(&mut self, call: u64, chain: Chain, keys: Vec<bitcoin::PrivateKey>) {
        let n = keys.len();
        let (held, list) = match kept_keys(keys, chain) {
            Ok(k) => k,
            Err(e) => return self.finish(call, failed(e), None),
        };
        let seed = self.hold(held);
        self.finish(
            call,
            Response::KeysReady { seed, keys: list },
            Some(result(
                true,
                &format!(
                    "{n} key{} kept.\n\nGallium looks up\ntheir addresses now.",
                    if n == 1 { "" } else { "s" }
                ),
            )),
        );
    }

    /// A brain wallet: the key is SHA-256 of the phrase (as the old
    /// brain wallet sites made it), compressed and uncompressed.
    fn enter_brain(&mut self, call: u64, network: &str) -> Result<(), String> {
        let chain = Chain::parse(network).ok_or_else(|| format!("unknown network {network}"))?;
        self.room_to_hold()?;
        let p = warn(text(
            "BRAIN WALLET",
            "Sweep only",
            "Its coins are moved to your\nwallet right away. Never use\nthe phrase again.",
        ));
        self.bring_to_front();
        self.pages(call, vec![p], move |d, call| {
            d.ask_brain(call, chain, None);
        });
        Ok(())
    }

    fn ask_brain(&mut self, call: u64, chain: Chain, error: Option<&str>) {
        let page = password(
            "PHRASE",
            "Type the phrase exactly:\nspaces and capitals count.",
            error,
        );
        self.ask_password(call, page, move |d, call, phrase| {
            if phrase.is_empty() {
                return d.ask_brain(call, chain, Some("empty: ✕ to cancel"));
            }
            use bitcoin::hashes::{Hash, sha256};
            let mut h = sha256::Hash::hash(phrase.as_bytes()).to_byte_array();
            let sk = bitcoin::secp256k1::SecretKey::from_slice(&h);
            h.iter_mut().for_each(|b| *b = 0);
            let Ok(sk) = sk else {
                return d.finish(call, failed("this phrase gives no valid key"), None);
            };
            let net = chain.network();
            let compressed = bitcoin::PrivateKey::new(sk, net);
            let mut uncompressed = compressed;
            uncompressed.compressed = false;
            let (held, list) = match kept_keys(vec![compressed, uncompressed], chain) {
                Ok(k) => k,
                Err(e) => return d.finish(call, failed(e), None),
            };
            let seed = d.hold(held);
            d.finish(
                call,
                Response::KeysReady { seed, keys: list },
                Some(result(
                    true,
                    "Phrase taken.\n\nGallium looks for\nits coins now.",
                )),
            );
        });
    }

    #[cfg(not(feature = "cktap"))]
    fn read_satscard(&mut self, _: u64, _: &str) -> Result<(), String> {
        Err("this build has no SATSCARD support".into())
    }

    #[cfg(not(feature = "cktap"))]
    fn satscard_keys(&mut self, _: u64, _: &str, _: String, _: bool) -> Result<(), String> {
        Err("this build has no SATSCARD support".into())
    }

    /// A SATSCARD on the reader, read without its code: every slot's
    /// state and address, for the app to look up.
    #[cfg(feature = "cktap")]
    fn read_satscard(&mut self, call: u64, network: &str) -> Result<(), String> {
        let chain = Chain::parse(network).ok_or_else(|| format!("unknown network {network}"))?;
        let card = crate::hw::satscard()?;
        self.bring_to_front();
        self.on_worker(
            call,
            "SATSCARD",
            None,
            String::new(),
            move |ui| card.read(ui),
            move |d, call, r| match r {
                Ok(info)
                    if (info.network == bitcoin::Network::Bitcoin) != (chain == Chain::Mainnet) =>
                {
                    d.finish(
                        call,
                        failed(format!(
                            "this SATSCARD is for {}, the wallet for {}",
                            if info.network == bitcoin::Network::Bitcoin {
                                "mainnet"
                            } else {
                                "testnet"
                            },
                            chain.name()
                        )),
                        None,
                    )
                }
                Ok(info) => {
                    use gallium_hw_cktap::SlotView;
                    let sealed = info
                        .slots
                        .get(info.active as usize)
                        .is_some_and(|s| matches!(s, SlotView::Sealed { checked: true, .. }));
                    let unsealed = info
                        .slots
                        .iter()
                        .filter(|s| matches!(s, SlotView::Unsealed { .. }))
                        .count();
                    let body = format!(
                        "SATSCARD {}\n{}{} unsealed slot{}.\n\nGallium looks up\nits coins now.",
                        info.ident,
                        if sealed {
                            format!("Slot {} sealed,\n", info.active)
                        } else {
                            String::new()
                        },
                        unsealed,
                        if unsealed == 1 { "" } else { "s" }
                    );
                    let slots = info
                        .slots
                        .iter()
                        .map(|s| match s {
                            SlotView::Unused => gallium_pipe::SatscardSlot {
                                state: "unused".into(),
                                address: String::new(),
                            },
                            SlotView::Sealed { addr, .. } => gallium_pipe::SatscardSlot {
                                state: "sealed".into(),
                                address: addr.clone(),
                            },
                            SlotView::Unsealed { addr } => gallium_pipe::SatscardSlot {
                                state: "unsealed".into(),
                                address: addr.clone(),
                            },
                        })
                        .collect();
                    d.finish(
                        call,
                        Response::Satscard {
                            card: info.ident,
                            version: info.version,
                            active: info.active,
                            slots,
                        },
                        Some(result(true, &body)),
                    )
                }
                Err(e) => d.finish(call, hw_failed("SATSCARD", e), None),
            },
        );
        Ok(())
    }

    /// A SATSCARD's keys for one sweep: with `unseal`, its active slot is
    /// unsealed first (the user agrees here: it cannot be undone).
    #[cfg(feature = "cktap")]
    fn satscard_keys(
        &mut self,
        call: u64,
        network: &str,
        card: String,
        unseal: bool,
    ) -> Result<(), String> {
        let chain = Chain::parse(network).ok_or_else(|| format!("unknown network {network}"))?;
        self.room_to_hold()?;
        let sc = crate::hw::satscard()?;
        let run = move |d: &mut Device, call: u64| {
            d.on_worker(
                call,
                "SATSCARD",
                None,
                String::new(),
                move |ui| sc.keys(ui, &card, unseal),
                move |d, call, r| match r {
                    Ok(keys) if keys.is_empty() => {
                        d.finish(call, failed("the card has no unsealed slot"), None)
                    }
                    Ok(keys) => {
                        let net = chain.network();
                        let n = keys.len();
                        let keys = keys
                            .iter()
                            .map(|(_, k)| bitcoin::PrivateKey::new(k.key(), net))
                            .collect();
                        let (held, list) = match kept_keys(keys, chain) {
                            Ok(k) => k,
                            Err(e) => return d.finish(call, failed(e), None),
                        };
                        let seed = d.hold(held);
                        d.finish(
                            call,
                            Response::KeysReady { seed, keys: list },
                            Some(result(
                                true,
                                &format!(
                                    "{n} slot key{} taken.\n\nGallium looks for\nthe coins now.",
                                    if n == 1 { "" } else { "s" }
                                ),
                            )),
                        )
                    }
                    Err(e) => d.finish(call, hw_failed("SATSCARD", e), None),
                },
            )
        };
        self.bring_to_front();
        if unseal {
            let p = warn(text(
                "UNSEAL",
                "Cannot be undone",
                "The card's active slot is\nunsealed: its key comes out\nand its coins are swept to\nyour wallet. ✓ unseals.",
            ));
            self.pages(call, vec![p], run);
        } else {
            run(self, call);
        }
        Ok(())
    }

    /// A wallet of kept keys: each key's addresses, then the password.
    fn create_from_keys(
        &mut self,
        call: u64,
        seed: SeedId,
        name: String,
        keys: Vec<KeySpec>,
        dust: u64,
    ) -> Result<(), String> {
        let held = self.held_seed(seed)?;
        let preview = wallets::keys_wallet(&name, held.chain, &held.secrets()?, &keys)?;
        test_here(&preview, None, &held.secrets()?)?;
        let n = keys.len();
        let mut pages = vec![text(
            "NEW WALLET",
            &name,
            &format!(
                "{n} private key{} on {}.\n\nCheck each one's\naddresses next.",
                if n == 1 { "" } else { "s" },
                held.chain.name()
            ),
        )];
        for (i, k) in preview.keychains().iter().enumerate().take(WATCH_PAGES) {
            let addrs: Vec<_> = preview
                .addresses()
                .iter()
                .filter(|a| a.keychain == k.id)
                .collect();
            let Some(first) = addrs.first() else { continue };
            let more: Vec<String> = addrs[1..]
                .iter()
                .map(|a| {
                    format!(
                        "{} {}…",
                        a.script_type.short(),
                        &a.address.to_string()[..10]
                    )
                })
                .collect();
            pages.push(address(
                "KEY",
                &format!("{} of {n}", i + 1),
                &first.address.to_string(),
                &format!(
                    "{}{}",
                    first.script_type.label(),
                    if more.is_empty() {
                        String::new()
                    } else {
                        format!("\nalso {}", more.join(", "))
                    }
                ),
                false,
            ));
        }
        let secrets = held.sealed()?;
        self.bring_to_front();
        self.pages(call, pages, move |d, call| {
            d.new_password(
                call,
                name,
                dust,
                NewKind::Built {
                    wallet: Box::new(preview),
                    secrets,
                    seeds: vec![seed],
                    key_files: Vec::new(),
                },
                None,
            )
        });
        Ok(())
    }

    /// A wallet of private keys with none yet: the password, then empty.
    fn create_empty_keys(
        &mut self,
        call: u64,
        name: String,
        network: &str,
        dust: u64,
    ) -> Result<(), String> {
        wallets::check_name(&name)?;
        let chain = Chain::parse(network).ok_or_else(|| format!("unknown network {network}"))?;
        let preview = gallium_core::wallet::Wallet::watch_only(&name, chain);
        let pages = vec![text(
            "NEW WALLET",
            &name,
            &format!(
                "Private keys on {},
none yet.

Import them later:
Wallet → Import
private keys.",
                chain.name()
            ),
        )];
        self.bring_to_front();
        self.pages(call, pages, move |d, call| {
            d.new_password(
                call,
                name,
                dust,
                NewKind::Built {
                    wallet: Box::new(preview),
                    secrets: wallets::Sealed::none(),
                    seeds: Vec::new(),
                    key_files: Vec::new(),
                },
                None,
            )
        });
        Ok(())
    }

    // ---- multisig

    #[allow(clippy::too_many_arguments)]
    fn create_multisig(
        &mut self,
        call: u64,
        name: String,
        network: &str,
        descriptor: String,
        seeds: Vec<SeedId>,
        devices: std::collections::BTreeMap<String, String>,
        key_files: Vec<SeedId>,
        dust: u64,
    ) -> Result<(), String> {
        let chain = Chain::parse(network).ok_or_else(|| format!("unknown network {network}"))?;
        if let Some(s) = key_files.iter().find(|s| !seeds.contains(s)) {
            return Err(format!(
                "key file for seed {s}, which is not one of the seeds"
            ));
        }
        if devices
            .values()
            .any(|d| !gallium_core::types::is_hardware(d))
        {
            return Err("key files are named by their seeds, not as devices".into());
        }
        // Seeds in the wallet file, and seeds in key files of their own
        // (read from one, or to be written to a new one).
        let mut in_file: Vec<&HeldSeed> = Vec::new();
        let mut apart: Vec<(SeedId, &HeldSeed)> = Vec::new();
        for s in &seeds {
            let h = self.held_seed(*s)?;
            if h.key_file.is_some() || key_files.contains(s) {
                apart.push((*s, h));
            } else {
                in_file.push(h);
            }
        }
        let here: Vec<String> = in_file.iter().map(|h| h.fingerprint.clone()).collect();
        let (mut wallet, secrets) = wallets::multisig_wallet(&name, chain, &descriptor, &in_file)?;
        let secrets = wallets::Sealed::new(&secrets, chain.network())?;
        let p = wallet.keychains()[0]
            .policy()
            .ok_or("not multisig")?
            .clone();
        let mut all_devices = devices.clone();
        // Existing key files go in now; new ones get their ids once their
        // passwords are set.
        let mut to_write: Vec<(String, String, wallets::Sealed)> = Vec::new();
        for (_, h) in &apart {
            if h.chain != chain {
                return Err("a seed for another network".into());
            }
            if !h.holds_key_of(&p) {
                return Err(format!(
                    "seed [{}] is none of the multisig's keys",
                    h.fingerprint
                ));
            }
            if here.contains(&h.fingerprint) || all_devices.contains_key(&h.fingerprint) {
                return Err(format!("seed [{}] twice", h.fingerprint));
            }
            match &h.key_file {
                Some(id) => {
                    all_devices.insert(
                        h.fingerprint.clone(),
                        format!("{}{id}", gallium_core::types::KEY_FILE_PREFIX),
                    );
                }
                None => to_write.push((
                    format!("{name} [{}]", h.fingerprint),
                    h.fingerprint.clone(),
                    h.sealed()?,
                )),
            }
        }
        let new_files: Vec<String> = to_write.iter().map(|(_, fp, _)| fp.clone()).collect();
        for (fp, dev) in &devices {
            if !p.keys.iter().any(|k| k.fingerprint.to_string() == *fp) {
                return Err(format!("[{fp}] on {dev} is none of the multisig's keys"));
            }
            if here.contains(fp) || apart.iter().any(|(_, h)| h.fingerprint == *fp) {
                return Err(format!("[{fp}] is both a seed here and on a device"));
            }
            crate::hw::check_on(dev)?;
            match gallium_hw_qr::profile(dev) {
                Some(q) => q.takes_keys(p.keys.len())?,
                None if crate::hw::driver(dev).is_none() => {
                    return Err(format!(
                        "this signer cannot sign multisig with {}",
                        gallium_core::types::device_name(dev)
                    ));
                }
                None => {}
            }
        }
        // Each seed here signs alone for the first address.
        for h in in_file.iter().copied().chain(apart.iter().map(|(_, h)| *h)) {
            test_here(&wallet, Some(&h.fingerprint), &h.secrets()?)?;
        }
        // QR devices learn the multisig from its setup file (USB ones are
        // told by their drivers when they first sign or show an address).
        let qr_keys: Vec<(String, &'static gallium_hw_qr::Profile)> = devices
            .iter()
            .filter_map(|(fp, dev)| Some((fp.clone(), gallium_hw_qr::profile(dev)?)))
            .collect();
        let setup = p.setup_file(&name);
        let first = wallet
            .peek_fresh(wallet.keychains()[0].id, false)
            .map(|a| wallet.addr(a).address.to_string())
            .unwrap_or_default();
        wallet.key_devices = all_devices.clone();
        let keys: Vec<String> = p
            .keys
            .iter()
            .map(|k| {
                let f = k.fingerprint.to_string();
                if here.contains(&f) {
                    format!("{f} here")
                } else if new_files.contains(&f) {
                    format!("{f} new key file")
                } else if let Some(d) = all_devices.get(&f) {
                    if gallium_core::types::is_hardware(d) {
                        format!("{f} on {}", gallium_core::types::device_name(d))
                    } else {
                        format!("{f} key file")
                    }
                } else {
                    format!("{f} elsewhere")
                }
            })
            .collect();
        let mut pages = vec![text(
            "MULTISIG",
            &p.size(),
            &format!(
                "“{name}”\n{}\non {}\nkeys:\n{}",
                p.script_type.label(),
                chain.name(),
                keys.join("\n")
            ),
        )];
        if in_file.len() > 1 {
            pages.push(warn(text(
                "SEVERAL KEYS",
                &format!("{} keys here", in_file.len()),
                "They go in one wallet file:\nwhoever opens it holds\nall of them. Fine for\ntrying; for savings, keep\nkeys on different devices\nor in key files of\ntheir own.",
            )));
        }
        if !to_write.is_empty() {
            pages.push(key_file_page(to_write.len()));
        }
        pages.extend(keychain_pages(&wallet, 0, "MULTISIG", None));
        pages.push(text(
            "BACKUP",
            "Keep the descriptor",
            "Seed words alone cannot\nrestore a multisig: save\nthe descriptor Gallium\nshows (all public keys).",
        ));
        self.bring_to_front();
        self.pages(call, pages, move |d, call| {
            let rest = move |d: &mut Device, call| {
                d.key_file_passwords(
                    call,
                    chain,
                    to_write,
                    Vec::new(),
                    Box::new(move |d, call, pending| {
                        let mut wallet = wallet;
                        for k in &pending {
                            wallet
                                .key_devices
                                .insert(k.header.fingerprint.clone(), k.device());
                        }
                        d.new_password(
                            call,
                            name,
                            dust,
                            NewKind::Built {
                                wallet: Box::new(wallet),
                                secrets,
                                seeds,
                                key_files: pending,
                            },
                            None,
                        )
                    }),
                )
            };
            if qr_keys.is_empty() {
                rest(d, call)
            } else {
                d.qr_setup(call, qr_keys, setup, first, rest)
            }
        });
        Ok(())
    }

    /// A new multisig's setup for the QR devices holding its keys
    /// (`keys`: fingerprint, device): the setup file as animated `bytes`
    /// codes for their Import from QR, then its first address as a code
    /// for their Verify Address; then `then`.
    fn qr_setup(
        &mut self,
        call: u64,
        keys: Vec<(String, &'static gallium_hw_qr::Profile)>,
        setup: String,
        first: String,
        then: impl FnOnce(&mut Device, u64) + 'static,
    ) {
        let Some(p) = keys.first().map(|(_, p)| *p) else {
            return then(self, call);
        };
        let name = p.name;
        let fps: Vec<String> = keys.iter().map(|(f, _)| format!("[{f}]")).collect();
        let codes = match scan::bytes_images(p, setup.as_bytes()) {
            Ok(c) => c,
            Err(e) => return self.finish(call, failed(e), None),
        };
        let hint = format!(
            "{name} {}: {}\n✓ once it took it.",
            fps.join(" "),
            p.multisig_import
        );
        self.show_codes(call, "MULTISIG SETUP", &hint, codes, move |d, call| {
            if first.is_empty() {
                return then(d, call);
            }
            let verify = Page {
                qr: crate::qr::image(&first),
                body: format!(
                    "{}\nIt should find it in\nthis multisig.",
                    p.verify_steps(true)
                )
                .into(),
                ..page(QR, &format!("VERIFY ON {}", name.to_uppercase()))
            };
            d.pages(call, vec![verify], then)
        });
    }

    /// Asks a password for each seed in `todo` (label, fingerprint,
    /// secrets), in order, for a new key file of its own; then `then`
    /// with them all.
    fn key_file_passwords(
        &mut self,
        call: u64,
        chain: Chain,
        mut todo: Vec<(String, String, wallets::Sealed)>,
        mut done: Vec<crate::keyfiles::PendingKeyFile>,
        then: KeyFilesDone,
    ) {
        if todo.is_empty() {
            return then(self, call, done);
        }
        let (label, fp, secrets) = todo.remove(0);
        self.new_key_file_password(call, label.clone(), fp.clone(), None, move |d, call, pw| {
            match crate::keyfiles::PendingKeyFile::new(chain, &fp, &label, secrets, pw) {
                Ok(k) => {
                    done.push(k);
                    d.key_file_passwords(call, chain, todo, done, then)
                }
                Err(e) => d.finish(call, failed(e), None),
            }
        });
    }

    /// A new key file's password, twice; never empty.
    fn new_key_file_password(
        &mut self,
        call: u64,
        label: String,
        fp: String,
        error: Option<&str>,
        then: impl FnOnce(&mut Device, u64, Zeroizing<String>) + 'static,
    ) {
        let body = format!("New password for\nkey file {label}\nseed [{fp}]");
        self.ask_password(
            call,
            password("NEW PASSWORD", &body, error),
            move |d, call, pw1| {
                if pw1.is_empty() {
                    return d.new_key_file_password(
                        call,
                        label,
                        fp,
                        Some("a key file needs a password"),
                        then,
                    );
                }
                let body = format!("Repeat the new password for\nkey file {label}");
                d.ask_password(
                    call,
                    password("REPEAT", &body, None),
                    move |d, call, pw2| {
                        if pw1 != pw2 {
                            return d.new_key_file_password(
                                call,
                                label,
                                fp,
                                Some("the passwords differ"),
                                then,
                            );
                        }
                        then(d, call, pw1)
                    },
                );
            },
        );
    }

    /// A hardware wallet's key at `path`, for a multisig.
    fn device_key(
        &mut self,
        call: u64,
        device: &str,
        network: &str,
        path: &str,
    ) -> Result<(), String> {
        let chain = Chain::parse(network).ok_or("unknown network")?;
        let (_, dp) = wallets::parse_path(path)?;
        if let Some(p) = gallium_hw_qr::profile(device) {
            crate::hw::check_on(device)?;
            return self.qr_multisig_key(call, p, chain, dp);
        }
        if crate::hw::is_emulated(device) {
            return Err("the Ledger emulator is for demo wallets only".into());
        }
        crate::hw::check_on(device)?;
        let driver = crate::hw::driver(device).ok_or(format!("unknown device {device:?}"))?;
        let name = driver.name();
        let net = chain.network();
        self.on_device(
            call,
            driver.clone(),
            None,
            "Confirm on the device\nif it asks.".into(),
            move |dr, ui| dr.key(net, &dp, ui),
            move |d, call, r| match r {
                Ok(k) => {
                    let body = format!(
                        "Read the multisig key\nof {name} [{}].{}",
                        k.fingerprint,
                        update_note(&*driver)
                    );
                    d.finish(
                        call,
                        Response::SeedKey { key: k.expr() },
                        Some(result(true, &body)),
                    )
                }
                Err(e) => d.finish(call, hw_failed(name, e), None),
            },
        );
        Ok(())
    }

    /// A QR device's multisig key, read with the camera from its export.
    /// It exports the key of its own active account: one other than
    /// `asked` is shown as a warning and taken only on ✓.
    fn qr_multisig_key(
        &mut self,
        call: u64,
        p: &'static gallium_hw_qr::Profile,
        chain: Chain,
        asked: bitcoin::bip32::DerivationPath,
    ) -> Result<(), String> {
        let script_type = match asked.as_ref().get(3) {
            Some(bitcoin::bip32::ChildNumber::Hardened { index: 2 }) => ScriptType::P2wshMulti,
            Some(bitcoin::bip32::ChildNumber::Hardened { index: 1 }) => ScriptType::P2shP2wshMulti,
            _ => {
                return Err(format!(
                    "{} gives only BIP48 multisig keys (m/48'/…'/…'/2' or 1'), not {asked}",
                    p.name
                ));
            }
        };
        let name = p.name;
        let intro = text(
            &name.to_uppercase(),
            "Multisig key",
            &format!(
                "On {name}: {}\n\n✓ opens the camera here.",
                p.multisig_export_on(chain.network())?
            ),
        );
        self.bring_to_front();
        self.pages(call, vec![intro], move |d, call| {
            d.scan(
                call,
                p,
                &format!("SCAN {}", name.to_uppercase()),
                &format!("Hold up {name}'s\nmultisig QR code."),
                move |d, call, kind, data| {
                    match gallium_hw_qr::ur::multisig_key(&kind, &data, chain.network(), script_type)
                    {
                        Ok(k) if k.path == asked => d.qr_multisig_key_read(call, p, k),
                        Ok(k) => {
                            let page = warn(text(
                                "OTHER ACCOUNT",
                                &format!("{name} [{}]", k.fingerprint),
                                &format!(
                                    "Asked for\nm/{asked}\n{name} gave\nm/{}\n(its active account).\n\n✓ takes this one,\n✕ refuses it.",
                                    k.path
                                ),
                            ));
                            d.pages(call, vec![page], move |d, call| {
                                d.qr_multisig_key_read(call, p, k)
                            });
                        }
                        Err(e) => {
                            d.finish(call, failed(format!("{name}'s multisig key: {e}")), None)
                        }
                    }
                },
            )
        });
        Ok(())
    }

    fn qr_multisig_key_read(
        &mut self,
        call: u64,
        p: &'static gallium_hw_qr::Profile,
        k: gallium_core::multisig::MultiKey,
    ) {
        let body = format!(
            "Read the multisig key\nof {} [{}].\n\nIt needs the setup too:\nGallium shows it once\nthe wallet is made.",
            p.name, k.fingerprint
        );
        self.finish(
            call,
            Response::SeedKey { key: k.expr() },
            Some(result(true, &body)),
        )
    }

    // ---- sweep
    // ---- sweep

    /// Signs a sweep of kept keys (private keys, a brain wallet) after the review; the
    /// outputs paying the open wallet `to` are shown as yours.
    fn sign_held(
        &mut self,
        call: u64,
        seed: SeedId,
        psbt: String,
        to: Option<WalletId>,
    ) -> Result<(), String> {
        let psbt = Psbt::from_str(psbt.trim()).map_err(|e| format!("PSBT: {e}"))?;
        let held = self.free_seed(seed)?;
        let net = held.chain.network();
        let mut r = gallium_core::device::review(&psbt, &held.secrets()?, net)
            .map_err(|e| e.to_string())?;
        if r.inputs.iter().any(|i| i.ours.is_none()) {
            return Err("an input that is not from the kept keys".into());
        }
        // The kept keys are being emptied: only `to`'s addresses are ours.
        r.only_known(&psbt, |_| false);
        if let Some(to) = to {
            let w = self.wallets.get(to)?;
            let name = w.name().to_string();
            let wl = w.wallet()?;
            for o in r.outputs.iter_mut() {
                let spk = bitcoin::Address::from_str(&o.address)
                    .ok()
                    .map(|a| a.assume_checked().script_pubkey());
                if spk.is_some_and(|spk| wl.addr_by_spk(&spk).is_some()) {
                    o.ours = Some(format!("wallet {name}"));
                    o.stray = None;
                }
            }
        }
        let mut pages = vec![warn(text(
            "SWEEP",
            "Kept keys",
            "Everything its keys hold\nmoves in one transaction.",
        ))];
        pages.extend(review_pages(&r));
        self.bring_to_front();
        self.pages(call, pages, move |d, call| {
            let mut psbt = psbt;
            let r = d.held_seed(seed).and_then(|h| {
                gallium_core::device::sign(&mut psbt, &h.secrets()?, net).map_err(|e| e.to_string())
            });
            match r {
                Ok(_) => d.finish(
                    call,
                    Response::PsbtSigned {
                        psbt: psbt.to_string(),
                    },
                    Some(result(true, "Signed.\nGallium sends it now.")),
                ),
                Err(e) => d.finish(call, failed(e), None),
            }
        });
        Ok(())
    }

    // ---- wallet from a kept seed

    fn create_from_seed(
        &mut self,
        call: u64,
        seed: SeedId,
        name: String,
        accounts: Vec<AccountSpec>,
        dust: u64,
        key_file: bool,
    ) -> Result<(), String> {
        let held = self.free_seed(seed)?;
        if (key_file || held.key_file.is_some()) && held.device.is_none() {
            return self.create_with_key_file(call, seed, name, accounts, dust);
        }
        if let Some(dev) = &held.device {
            let w = held.device_wallet(&name, &accounts)?;
            let n = w.keychains().len();
            let qr = gallium_hw_qr::profile(&dev.id);
            let dev = gallium_core::types::device_name(&dev.id).to_string();
            let from_file = held.device.as_ref().is_some_and(|d| d.from_file);
            let mut pages = vec![text(
                "NEW WALLET",
                &name,
                &device_intro(
                    &dev,
                    &held.fingerprint,
                    held.chain.name(),
                    n,
                    qr.is_some(),
                    from_file,
                ),
            )];
            pages.extend(keychain_pages(&w, 0, "ACCOUNT", qr));
            self.bring_to_front();
            self.pages(call, pages, move |d, call| {
                d.new_password(
                    call,
                    name,
                    dust,
                    NewKind::Built {
                        wallet: Box::new(w),
                        secrets: wallets::Sealed::none(),
                        seeds: vec![seed],
                        key_files: Vec::new(),
                    },
                    None,
                )
            });
            return Ok(());
        }
        let preview = wallets::seed_wallet(&name, held.chain, &held.secrets()?, &accounts)?;
        test_here(&preview, None, &held.secrets()?)?;
        let n = preview.keychains().len();
        let mut pages = vec![text(
            "NEW WALLET",
            &name,
            &format!(
                "From seed [{}]{}\non {}, {n} account{}.\n\nCheck each one's first\naddress next.",
                held.fingerprint,
                if held.passphrase { " + passphrase" } else { "" },
                held.chain.name(),
                if n == 1 { "" } else { "s" },
            ),
        )];
        pages.extend(keychain_pages(&preview, 0, "ACCOUNT", None));
        let (chain, secrets) = (held.chain, held.sealed()?);
        self.bring_to_front();
        self.pages(call, pages, move |d, call| {
            d.new_password(
                call,
                name,
                dust,
                NewKind::Seed {
                    chain,
                    secrets,
                    accounts,
                    seed,
                },
                None,
            )
        });
        Ok(())
    }

    /// A wallet whose seed is in a key file of its own: the one it was
    /// read from, or a new one (its password is asked first). The wallet
    /// file then holds no keys.
    fn create_with_key_file(
        &mut self,
        call: u64,
        seed: SeedId,
        name: String,
        accounts: Vec<AccountSpec>,
        dust: u64,
    ) -> Result<(), String> {
        let held = self.held_seed(seed)?;
        if !held.secrets()?.has_seed() {
            return Err("only a seed can go in a key file".into());
        }
        let mut preview = wallets::seed_wallet(&name, held.chain, &held.secrets()?, &accounts)?;
        test_here(&preview, None, &held.secrets()?)?;
        let n = preview.keychains().len();
        let existing = held.key_file.clone();
        let mut pages = vec![text(
            "NEW WALLET",
            &name,
            &format!(
                "From seed [{}]{}\non {}, {n} account{}.\n{}\n\nCheck each one's first\naddress next.",
                held.fingerprint,
                if held.passphrase { " + passphrase" } else { "" },
                held.chain.name(),
                if n == 1 { "" } else { "s" },
                if existing.is_some() {
                    "Signs with its key file."
                } else {
                    "In a new key file."
                },
            ),
        )];
        if existing.is_none() {
            pages.push(key_file_page(1));
        }
        pages.extend(keychain_pages(&preview, 0, "ACCOUNT", None));
        let (chain, fp, secrets) = (held.chain, held.fingerprint.clone(), held.sealed()?);
        self.bring_to_front();
        self.pages(call, pages, move |d, call| {
            let todo = match &existing {
                Some(_) => Vec::new(),
                None => vec![(name.clone(), fp, secrets)],
            };
            d.key_file_passwords(
                call,
                chain,
                todo,
                Vec::new(),
                Box::new(move |d, call, pending| {
                    preview.device = match (&existing, pending.first()) {
                        (Some(id), _) => {
                            Some(format!("{}{id}", gallium_core::types::KEY_FILE_PREFIX))
                        }
                        (None, Some(k)) => Some(k.device()),
                        (None, None) => return d.finish(call, failed("no key file"), None),
                    };
                    d.new_password(
                        call,
                        name,
                        dust,
                        NewKind::Built {
                            wallet: Box::new(preview),
                            secrets: wallets::Sealed::none(),
                            seeds: vec![seed],
                            key_files: pending,
                        },
                        None,
                    )
                }),
            )
        });
        Ok(())
    }

    /// *Device*: unlocks key file `file` and keeps its seed for the wizard.
    fn open_key_file(&mut self, call: u64, file: String, network: &str) -> Result<(), String> {
        let chain = Chain::parse(network).ok_or("unknown network")?;
        let (path, f) = crate::keyfiles::find(&self.wallets.key_dirs(), &file)
            .ok_or("that key file is not here any more")?;
        if !f.header.network.eq_ignore_ascii_case(chain.name()) {
            return Err(format!("that key file is for {}", f.header.network));
        }
        let place = crate::keyfiles::place(&path, &self.wallets.key_dirs()[0]);
        let body = format!(
            "Unlock key file\n{}\nseed [{}]\non {place}",
            f.header.label, f.header.fingerprint
        );
        self.bring_to_front();
        self.open_key_file_page(call, f, chain, body, None);
        Ok(())
    }

    fn open_key_file_page(
        &mut self,
        call: u64,
        f: gallium_store::KeyFile,
        chain: Chain,
        body: String,
        error: Option<&str>,
    ) {
        self.ask_password(
            call,
            password("KEY FILE", &body, error),
            move |d, call, pw| {
                let f2 = f.clone();
                d.work(
                    call,
                    "Unlocking the key file…",
                    move || {
                        let secrets = crate::keyfiles::unlock(&f2, &pw)?;
                        let held = HeldSeed::from_key_file(secrets, chain, &f2.header)?;
                        let keys = if held.seed_type.is_some() {
                            held.electrum_account_keys()?
                        } else {
                            held.account_keys(LOOKUP_ACCOUNTS)?
                        };
                        Ok::<_, String>((held, keys))
                    },
                    move |d, call, r| match r {
                        Ok((held, accounts)) => {
                            let (fingerprint, passphrase) =
                                (held.fingerprint.clone(), held.passphrase);
                            let kind = held.seed_type;
                            let seed = d.hold(held);
                            let body = format!(
                                "Key file unlocked.\nfingerprint {fingerprint}\n\nGallium looks up\nits accounts now."
                            );
                            d.finish(
                                call,
                                Response::SeedReady {
                                    seed,
                                    fingerprint,
                                    passphrase,
                                    accounts,
                                    electrum: kind.map(|t| t.name().to_string()),
                                    asks_passphrase: None,
                                },
                                Some(result(true, &body)),
                            )
                        }
                        Err(e) if e.contains("wrong password") => {
                            d.open_key_file_page(call, f, chain, body, Some("wrong password"))
                        }
                        Err(e) => d.finish(call, failed(e), None),
                    },
                );
            },
        );
    }

    fn create(&mut self, call: u64, name: String, dust: u64) -> Result<(), String> {
        wallets::check_name(&name)?;
        let intro = text(
            "NEW WALLET",
            &name,
            "A new random seed.\nChoose its password next.\nEmpty: not encrypted.",
        );
        self.bring_to_front();
        self.pages(call, vec![intro], move |d, call| {
            d.new_password(call, name, dust, NewKind::Demo, None)
        });
        Ok(())
    }

    fn create_watch_only(
        &mut self,
        call: u64,
        name: String,
        network: String,
        items: Vec<String>,
        script_type: String,
        dust: u64,
    ) -> Result<(), String> {
        wallets::check_name(&name)?;
        let chain = Chain::parse(&network).ok_or("unknown network")?;
        let default_type = ScriptType::parse(&script_type).ok_or("unknown script type")?;
        let (items, errors) = parse_watch(&items, chain)?;
        if let Some(e) = errors.first() {
            return Err(e.clone());
        }
        let preview = wallets::watch_only_wallet(&name, chain, &items, default_type)?;
        let mut pages = vec![text(
            "WATCH-ONLY",
            &name,
            &format!(
                "A new wallet without keys\non {}, watching:\n{}\n\nCheck each one next.",
                chain.name(),
                count_items(&items)
            ),
        )];
        pages.extend(watch_pages(&preview, 0));
        self.bring_to_front();
        self.pages(call, pages, move |d, call| {
            d.new_password(
                call,
                name,
                dust,
                NewKind::Watch {
                    chain,
                    items,
                    default_type,
                },
                None,
            )
        });
        Ok(())
    }

    // ---- watch

    fn add_watch(
        &mut self,
        call: u64,
        wallet: WalletId,
        items: Vec<String>,
        script_type: String,
    ) -> Result<(), String> {
        let default_type = ScriptType::parse(&script_type).ok_or("unknown script type")?;
        let w = self.wallets.get(wallet)?;
        let chain = Chain::parse(&w.public().chain).ok_or("unknown network")?;
        let (items, mut errors) = parse_watch(&items, chain)?;
        let mut preview = w.wallet()?;
        let before = preview.keychains().len();
        let mut added = Vec::new();
        for (i, it) in items.iter().enumerate() {
            match preview.add_watch(it, default_type, 0) {
                Ok(_) => added.push(it.clone()),
                Err(e) => errors.push(format!("item {}: {e}", i + 1)),
            }
        }
        if added.is_empty() {
            return Err(errors.join("; "));
        }
        let name = w.name().to_string();
        let mut pages = vec![text(
            "ADD TO WATCH",
            &count_items(&added),
            &format!("into {name}\n\nCheck each one next."),
        )];
        pages.extend(watch_pages(&preview, before));
        self.bring_to_front();
        self.pages(call, pages, move |d, call| {
            let r = (|| {
                let w = d.wallets.get_mut(wallet)?;
                let mut wl = w.wallet()?;
                let start = wl.keychains().len();
                for it in &added {
                    wl.add_watch(it, default_type, 0)
                        .map_err(|e| e.to_string())?;
                }
                let snap = wl.snapshot("signer");
                let keychains: Vec<_> = snap.keychains[start..].to_vec();
                let ids = key_ids(&WalletData {
                    keychains: keychains.clone(),
                    ..snap
                })?;
                w.allow(ids);
                Ok::<_, String>(keychains)
            })();
            match r {
                Ok(keychains) => {
                    let n = keychains.len();
                    d.finish(
                        call,
                        Response::Watched { keychains, errors },
                        Some(result(true, &format!("Watching {n} more."))),
                    )
                }
                Err(e) => d.finish(call, failed(e), None),
            }
        });
        Ok(())
    }

    /// Takes a watched address out of its wallet.
    fn remove_watch(&mut self, call: u64, wallet: WalletId, addr: String) -> Result<(), String> {
        self.wallets.get(wallet)?.can_unwatch(&addr)?;
        let body = "Its coins are not touched.";
        let pages = vec![address("STOP WATCHING", "", &addr, body, false)];
        self.bring_to_front();
        self.pages(call, pages, move |d, call| {
            // The app saves the wallet without it, as it does one added.
            match d.wallets.get_mut(wallet).and_then(|w| w.unwatch(&addr)) {
                Ok(()) => d.finish(
                    call,
                    Response::WatchRemoved,
                    Some(result(true, "Not watched\nany more.")),
                ),
                Err(e) => d.finish(call, failed(e), None),
            }
        });
        Ok(())
    }

    /// New password, twice; then creates the wallet.
    fn new_password(
        &mut self,
        call: u64,
        name: String,
        dust: u64,
        kind: NewKind,
        error: Option<&str>,
    ) {
        let body = format!("New password for\n{name}");
        self.ask_password(
            call,
            password("NEW PASSWORD", &body, error),
            move |d, call, pw1| {
                let warning = file_warning(match &kind {
                    NewKind::Watch { .. } => FileKeys::None,
                    NewKind::Built { secrets, .. } if secrets.is_empty() => FileKeys::None,
                    NewKind::Built { wallet, .. } => FileKeys::of(wallet),
                    NewKind::Demo | NewKind::Seed { .. } => FileKeys::Enough,
                });
                let body = format!("Repeat the password for\n{name}");
                d.ask_password(
                    call,
                    password("REPEAT", &body, None),
                    move |d, call, pw2| {
                        if pw1 != pw2 {
                            return d.new_password(
                                call,
                                name,
                                dust,
                                kind,
                                Some("the passwords differ"),
                            );
                        }
                        let go = move |d: &mut Device, call: u64| {
                            let (dir, kdf) = (d.wallets.dir().to_path_buf(), d.wallets.kdf());
                            d.work(
                                call,
                                "Creating the wallet\nand deriving its keys…",
                                move || {
                                    let pw = (!pw1.is_empty()).then_some(pw1.as_str());
                                    match kind {
                                        NewKind::Demo => {
                                            wallets::create(&dir, kdf, &name, dust, pw)
                                                .map(|w| (w, Vec::new()))
                                        }
                                        NewKind::Seed {
                                            chain,
                                            secrets,
                                            accounts,
                                            seed,
                                        } => wallets::create_from_seed(
                                            &dir,
                                            kdf,
                                            &name,
                                            chain,
                                            &secrets.open()?,
                                            &accounts,
                                            dust,
                                            pw,
                                        )
                                        .map(|w| (w, vec![seed])),
                                        NewKind::Watch {
                                            chain,
                                            items,
                                            default_type,
                                        } => wallets::create_watch_only(
                                            &dir,
                                            kdf,
                                            &name,
                                            chain,
                                            &items,
                                            default_type,
                                            dust,
                                            pw,
                                        )
                                        .map(|w| (w, Vec::new())),
                                        NewKind::Built {
                                            wallet,
                                            secrets,
                                            seeds,
                                            key_files,
                                        } => wallets::write_with_key_files(
                                            &dir,
                                            kdf,
                                            *wallet,
                                            &secrets.open()?,
                                            &key_files,
                                            dust,
                                            pw,
                                        )
                                        .map(|w| (w, seeds)),
                                    }
                                },
                                |d, call, r| match r {
                                    Ok((w, seeds)) => {
                                        // The seeds are in the wallet now.
                                        d.held.retain(|(id, _)| !seeds.contains(id));
                                        d.opened(call, w, "Created")
                                    }
                                    Err(e) => d.finish(call, failed(e), None),
                                },
                            );
                        };
                        if pw2.is_empty() {
                            let p = warn(text("NO PASSWORD", "Not encrypted", warning));
                            d.pages(call, vec![p], go);
                        } else {
                            go(d, call);
                        }
                    },
                );
            },
        );
    }

    // ---- open

    /// [`Request::OpenWallet`] of an unencrypted file not open yet: read in
    /// the background and answered without a screen. False if it
    /// needs the device (encrypted, or anything unusual): the normal open
    /// then runs.
    fn reopen_quietly(&mut self, call: u64, file: &str) -> bool {
        if self.wallets.is_open(file) {
            return false;
        }
        let Ok((path, header)) = self.wallets.find(file) else {
            return false;
        };
        if header.encryption.is_some() {
            return false;
        }
        let (kdf, file) = (self.wallets.kdf(), file.to_string());
        std::thread::spawn(move || {
            let r = caught(|| wallets::open(&path, &file, None, kdf))
                .unwrap_or_else(|| Err(JOB_FAILED.into()));
            let _ = slint::invoke_from_event_loop(move || {
                with_device(|d| match r {
                    // Opened meanwhile by another call: answer as that did.
                    Ok(_) if d.wallets.is_open(&file) => {
                        d.reply(call, failed("already open".to_string()))
                    }
                    Ok(w) => {
                        let (file, encrypted) = (w.file.clone(), w.encrypted());
                        let data = Box::new(w.public().clone());
                        let wallet = d.wallets.insert(w);
                        d.reply(
                            call,
                            Response::Opened {
                                wallet,
                                file,
                                encrypted,
                                data,
                            },
                        );
                    }
                    Err(e) => d.reply(call, failed(e)),
                })
            });
        });
        true
    }

    fn open(&mut self, call: u64, file: String) -> Result<(), String> {
        if self.wallets.is_open(&file) {
            return Err("already open".into());
        }
        let (path, header) = self.wallets.find(&file)?;
        if header.encryption.is_none() {
            let kdf = self.wallets.kdf();
            self.work(
                call,
                "Opening…",
                move || wallets::open(&path, &file, None, kdf),
                |d, call, r| match r {
                    Ok(w) => d.opened(call, w, "Opened"),
                    Err(e) => d.finish(call, failed(e), None),
                },
            );
            return Ok(());
        }
        self.open_encrypted(call, path, file, header.name, None);
        Ok(())
    }

    /// Renames a closed wallet file after showing both names (and its
    /// password, if encrypted).
    fn rename(&mut self, call: u64, file: String, name: String) -> Result<(), String> {
        if self.wallets.is_open(&file) {
            return Err("close the wallet first".into());
        }
        wallets::check_name(&name)?;
        let (path, header) = self.wallets.find(&file)?;
        let page = text(
            "RENAME",
            &name,
            &format!("New name for\n{}\n\n✓ renames it.", header.name),
        );
        let encrypted = header.encryption.is_some();
        self.pages(call, vec![page], move |d, call| {
            if encrypted {
                d.rename_encrypted(call, path, header.name, name, None);
            } else {
                d.renamed(call, path, None, header.name, name);
            }
        });
        Ok(())
    }

    fn rename_encrypted(
        &mut self,
        call: u64,
        path: std::path::PathBuf,
        old: String,
        name: String,
        error: Option<&str>,
    ) {
        let body = format!("Password of\n{old}");
        self.ask_password(
            call,
            password("RENAME", &body, error),
            move |d, call, pw| d.renamed(call, path, Some(pw), old, name),
        );
    }

    /// *Slow* if encrypted: the rename itself, on a worker thread.
    fn renamed(
        &mut self,
        call: u64,
        path: std::path::PathBuf,
        pw: Option<Zeroizing<String>>,
        old: String,
        name: String,
    ) {
        let (p2, n2) = (path.clone(), name.clone());
        self.work(
            call,
            "Renaming…",
            move || wallets::rename(&p2, pw.as_deref().map(String::as_str), &n2),
            move |d, call, r| match r {
                Ok(()) => d.finish(
                    call,
                    Response::Renamed { name: name.clone() },
                    Some(result(true, &format!("Renamed to\n{name}"))),
                ),
                Err(e) if e.contains("wrong password") => {
                    d.rename_encrypted(call, path, old, name, Some("wrong password"))
                }
                Err(e) => d.finish(call, failed(e), None),
            },
        );
    }

    /// Deletes a closed wallet file (moved aside) after a hold-to-confirm.
    /// Tells the app something changed on the signer's side.
    pub fn notify(&self, event: gallium_pipe::Event) {
        self.out.send(Reply::Event { event });
    }

    /// Turning off applies at once; turning on, asked by the app, waits
    /// for ✓ here, so the app cannot reopen what the user closed.
    fn set_switch(&mut self, call: u64, id: String, on: bool) -> Result<(), String> {
        let Some((id, name)) = crate::hw::switches().into_iter().find(|(i, _)| *i == id) else {
            return Err("no such device or feature".into());
        };
        if !switch_needs_yes(id, on) && !on {
            crate::hw::set_on(id, false)?;
            crate::settings::refresh();
            self.reply(call, switches());
            return Ok(());
        }
        // Already so.
        if on != crate::hw::is_off(id) {
            self.reply(call, switches());
            return Ok(());
        }
        // Only something to see: nothing to agree to.
        if !switch_needs_yes(id, on) {
            let res = match crate::hw::set_on(id, true) {
                Ok(()) => {
                    crate::settings::refresh();
                    switches()
                }
                Err(e) => failed(e),
            };
            self.reply(call, res);
            return Ok(());
        }
        let reader = id == crate::hw::SCREEN_READER;
        let page = Page {
            big: name.into(),
            body: if reader && !on {
                "Turn off?\nAsked by the app.\nNo screen reader can\nread this signer then.\nFrom its next start."
            } else if reader {
                "Turn on?\nAsked by the app.\nOther programs can then\nread this signer too.\nFrom its next start."
            } else {
                "Turn on?\nAsked by the app.\nIts code then runs\nwhen it is used."
            }
            .into(),
            ..page(TEXT, if on { "TURN ON?" } else { "TURN OFF?" })
        };
        self.pages(call, vec![page], move |d, call| {
            match crate::hw::set_on(id, on) {
                Ok(()) => {
                    crate::settings::refresh();
                    d.finish(
                        call,
                        switches(),
                        Some(result(
                            true,
                            &if reader {
                                let state = if on { "on" } else { "off" };
                                format!("{name}:\n{state} from the signer's\nnext start.")
                            } else {
                                format!("{name}\nis on.")
                            },
                        )),
                    )
                }
                Err(e) => d.finish(call, failed(e), None),
            }
        });
        Ok(())
    }

    fn delete(&mut self, call: u64, file: String) -> Result<(), String> {
        if self.wallets.is_open(&file) {
            return Err("close the wallet first".into());
        }
        let (path, header) = self.wallets.find(&file)?;
        let page = warn(Page {
            big: header.name.as_str().into(),
            body: "Delete this wallet?\nThe file moves to the\nwallets folder's \"deleted\"\nfolder. Hold ✓.".into(),
            ..page(HOLD, "DELETE?")
        });
        self.pages(call, vec![page], move |d, call| {
            match wallets::delete(&path) {
                Ok(to) => d.finish(
                    call,
                    Response::Deleted {
                        to: to.display().to_string(),
                    },
                    Some(result(
                        true,
                        &format!("Deleted.\nMoved to\n{}", to.display()),
                    )),
                ),
                Err(e) => d.finish(call, failed(e), None),
            }
        });
        Ok(())
    }

    fn open_encrypted(
        &mut self,
        call: u64,
        path: std::path::PathBuf,
        file: String,
        name: String,
        error: Option<&str>,
    ) {
        let body = format!("Open\n{name}");
        self.ask_password(
            call,
            password("UNLOCK", &body, error),
            move |d, call, pw| {
                let kdf = d.wallets.kdf();
                let (p2, f2) = (path.clone(), file.clone());
                d.work(
                    call,
                    "Unlocking…",
                    move || wallets::open(&p2, &f2, Some(&pw), kdf),
                    move |d, call, r| match r {
                        Ok(w) => d.opened(call, w, "Opened"),
                        Err(e) if e.contains("wrong password") => {
                            d.open_encrypted(call, path, file, name, Some("wrong password"))
                        }
                        Err(e) => d.finish(call, failed(e), None),
                    },
                );
            },
        );
    }

    // ---- keys

    /// Continues with `then` once the wallet's keys are unlocked, asking
    /// for the password on the device if needed.
    fn unlocked(
        &mut self,
        call: u64,
        wallet: WalletId,
        reason: &str,
        then: impl FnOnce(&mut Device, u64) + 'static,
    ) -> Result<(), String> {
        let w = self.wallets.get(wallet)?;
        // A wallet whose seed is in a key file: that file too.
        let file = w
            .public()
            .device
            .as_deref()
            .and_then(gallium_core::types::key_file_id)
            .filter(|id| !w.key_files.contains_key(*id))
            .map(str::to_string);
        let then: Then = match file {
            Some(id) => {
                let reason = reason.to_string();
                Box::new(move |d: &mut Device, call| {
                    d.key_file_unlocked(call, wallet, id, None, reason, Box::new(then))
                })
            }
            None => Box::new(then),
        };
        if !w.vault.locked() {
            then(self, call);
            return Ok(());
        }
        let sealed = w.vault.sealed_form().cloned().ok_or("no sealed keys")?;
        let body = format!("{reason}\n{}", w.name());
        self.unlock_page(call, wallet, sealed, body, None, then);
        Ok(())
    }

    /// Continues with `then` once the wallet's key file `id` is unlocked
    /// (found, and its password typed), unless it already is. `fp`: the
    /// seed it must hold, when known.
    fn key_file_unlocked(
        &mut self,
        call: u64,
        wallet: WalletId,
        id: String,
        fp: Option<String>,
        reason: String,
        then: Then,
    ) {
        match self.wallets.get(wallet) {
            Ok(w) if w.key_files.contains_key(&id) => return then(self, call),
            Ok(_) => {}
            Err(e) => return self.finish(call, failed(e), None),
        }
        let dirs = self.wallets.key_dirs();
        let Some((path, f)) = crate::keyfiles::find(&dirs, &id) else {
            let which = fp.as_deref().map(|f| format!(" [{f}]")).unwrap_or_default();
            let p = warn(text(
                "KEY FILE",
                "Not found",
                &format!(
                    "The key file{which}\nis in neither the signer's\nkeys folder nor “Gallium\nKeys” on a drive.\nConnect its drive, then ✓."
                ),
            ));
            return self.pages(call, vec![p], move |d, call| {
                d.key_file_unlocked(call, wallet, id, fp, reason, then)
            });
        };
        if let Some(want) = &fp
            && *want != f.header.fingerprint
        {
            return self.finish(
                call,
                failed(format!(
                    "key file {} holds [{}], not [{want}]",
                    f.header.label, f.header.fingerprint
                )),
                None,
            );
        }
        let place = crate::keyfiles::place(&path, &dirs[0]);
        let body = format!(
            "{reason}\nkey file {}\nseed [{}] on {place}",
            f.header.label, f.header.fingerprint
        );
        self.key_file_page(call, wallet, f, body, None, then);
    }

    fn key_file_page(
        &mut self,
        call: u64,
        wallet: WalletId,
        f: gallium_store::KeyFile,
        body: String,
        error: Option<&str>,
        then: Then,
    ) {
        self.ask_password(
            call,
            password("KEY FILE", &body, error),
            move |d, call, pw| {
                let f2 = f.clone();
                d.work(
                    call,
                    "Unlocking the key file…",
                    move || crate::keyfiles::unlock(&f2, &pw),
                    move |d, call, r| match r {
                        Ok(secrets) => {
                            let kept = d
                                .wallets
                                .get_mut(wallet)
                                .and_then(|w| w.keep_key_file(&f.header.id, &secrets));
                            match kept {
                                Ok(()) => then(d, call),
                                Err(e) => d.finish(call, failed(e), None),
                            }
                        }
                        Err(e) if e.contains("wrong password") => {
                            d.key_file_page(call, wallet, f, body, Some("wrong password"), then)
                        }
                        Err(e) => d.finish(call, failed(e), None),
                    },
                );
            },
        );
    }

    fn unlock_page(
        &mut self,
        call: u64,
        wallet: WalletId,
        sealed: gallium_core::persist::SealedVault,
        body: String,
        error: Option<&str>,
        then: Then,
    ) {
        self.ask_password(
            call,
            password("UNLOCK", &body, error),
            move |d, call, pw| {
                let s2 = sealed.clone();
                d.work(
                    call,
                    "Unlocking the keys…",
                    move || gallium_store::open_vault(&s2, &pw, b"").map_err(|e| e.to_string()),
                    move |d, call, r| match r {
                        Ok((secrets, key)) => {
                            let kept = d.wallets.get_mut(wallet).and_then(|w| {
                                let net = w.network();
                                w.vault.keep_unlocked(&secrets, key, net)
                            });
                            match kept {
                                Ok(()) => then(d, call),
                                Err(e) => d.finish(call, failed(e), None),
                            }
                        }
                        Err(e) if e.contains("wrong password") => {
                            d.unlock_page(call, wallet, sealed, body, Some("wrong password"), then)
                        }
                        Err(e) => d.finish(call, failed(e), None),
                    },
                );
            },
        );
    }

    fn secrets(&self, wallet: WalletId) -> Result<gallium_core::secrets::Secrets, String> {
        self.wallets
            .get(wallet)?
            .secrets()
            .ok_or("the keys are locked")?
    }

    // ---- password

    fn change_password(&mut self, call: u64, wallet: WalletId) -> Result<(), String> {
        let w = self.wallets.get(wallet)?;
        self.bring_to_front();
        if !w.encrypted() {
            self.set_password(call, wallet, None);
            return Ok(());
        }
        let body = format!("Current password of\n{}", w.name());
        self.current_password(call, wallet, body, None);
        Ok(())
    }

    /// A new password for the wallet's key file of seed `fp`.
    fn key_file_password(&mut self, call: u64, wallet: WalletId, fp: String) -> Result<(), String> {
        let restored = self.wallets.get(wallet)?.wallet()?;
        let ids: Vec<String> = restored
            .key_file()
            .into_iter()
            .chain(
                restored
                    .key_devices
                    .values()
                    .filter_map(|d| gallium_core::types::key_file_id(d)),
            )
            .map(str::to_string)
            .collect();
        if ids.is_empty() {
            return Err("this wallet has no key file".into());
        }
        let dirs = self.wallets.key_dirs();
        let found = ids
            .iter()
            .filter_map(|id| crate::keyfiles::find(&dirs, id))
            .find(|(_, f)| f.header.fingerprint == fp);
        let Some((path, f)) = found else {
            let p = warn(text(
                "KEY FILE",
                "Not found",
                &format!(
                    "The key file [{fp}]\nis in neither the signer's\nkeys folder nor “Gallium\nKeys” on a drive.\nConnect its drive, then ✓."
                ),
            ));
            self.bring_to_front();
            self.pages(call, vec![p], move |d, call| {
                if let Err(e) = d.key_file_password(call, wallet, fp) {
                    d.finish(call, failed(e), None)
                }
            });
            return Ok(());
        };
        self.bring_to_front();
        self.key_file_old_password(call, path, f, None);
        Ok(())
    }

    fn key_file_old_password(
        &mut self,
        call: u64,
        path: std::path::PathBuf,
        f: gallium_store::KeyFile,
        error: Option<&str>,
    ) {
        let body = format!(
            "Current password of\nkey file {}\nseed [{}]",
            f.header.label, f.header.fingerprint
        );
        self.ask_password(
            call,
            password("KEY FILE", &body, error),
            move |d, call, old| {
                let (label, fp) = (f.header.label.clone(), f.header.fingerprint.clone());
                d.new_key_file_password(call, label, fp, None, move |d, call, new| {
                    let kdf = d.wallets.kdf();
                    let f2 = f.clone();
                    let p2 = path.clone();
                    d.work(
                        call,
                        "Changing the key file's\npassword…",
                        move || crate::keyfiles::change_password(&p2, &f2, &old, &new, kdf),
                        move |d, call, r| match r {
                            Ok(()) => d.finish(
                                call,
                                Response::PasswordChanged { encrypted: true },
                                Some(result(true, "Key file password\nchanged.")),
                            ),
                            Err(e) if e.contains("wrong password") => {
                                d.key_file_old_password(call, path, f, Some("wrong password"))
                            }
                            Err(e) => d.finish(call, failed(e), None),
                        },
                    );
                });
            },
        );
    }

    fn current_password(&mut self, call: u64, wallet: WalletId, body: String, error: Option<&str>) {
        self.ask_password(
            call,
            password("CURRENT PASSWORD", &body, error),
            move |d, call, pw| {
                let Ok(w) = d.wallets.get(wallet) else {
                    return d.finish(call, failed("the wallet was closed"), None);
                };
                let (path, sealed) = (w.path.clone(), w.vault.sealed_form().cloned());
                d.work(
                    call,
                    "Checking the password…",
                    move || wallets::check_password(&path, sealed, &pw),
                    move |d, call, r| match r {
                        Ok(_) => d.set_password(call, wallet, None),
                        Err(e) if e.contains("wrong password") => {
                            d.current_password(call, wallet, body, Some("wrong password"))
                        }
                        Err(e) => d.finish(call, failed(e), None),
                    },
                );
            },
        );
    }

    /// The new password, twice, then re-encrypts. The current one was
    /// checked (or there was none); a locked vault is opened with it.
    fn set_password(&mut self, call: u64, wallet: WalletId, error: Option<&str>) {
        let name = self
            .wallets
            .get(wallet)
            .map(|w| w.name().to_string())
            .unwrap_or_default();
        // Not known: the worst is said.
        let keys = self.wallets.get(wallet).and_then(|w| w.wallet());
        let warning = file_warning(keys.map_or(FileKeys::Enough, |w| FileKeys::of(&w)));
        let body = format!("New password for\n{name}\nEmpty: no encryption");
        self.ask_password(
            call,
            password("NEW PASSWORD", &body, error),
            move |d, call, pw1| {
                let body = format!("Repeat the new password for\n{name}");
                d.ask_password(
                    call,
                    password("REPEAT", &body, None),
                    move |d, call, pw2| {
                        if pw1 != pw2 {
                            return d.set_password(call, wallet, Some("the passwords differ"));
                        }
                        let go = move |d: &mut Device, call: u64| {
                            let r =
                                d.unlocked(call, wallet, "Unlock to re-encrypt", move |d, call| {
                                    d.rekey(call, wallet, pw1)
                                });
                            if let Err(e) = r {
                                d.finish(call, failed(e), None);
                            }
                        };
                        if pw2.is_empty() {
                            let p = warn(text("NO PASSWORD", "Remove encryption?", warning));
                            d.pages(call, vec![p], go);
                        } else {
                            go(d, call);
                        }
                    },
                );
            },
        );
    }

    fn rekey(&mut self, call: u64, wallet: WalletId, pw: Zeroizing<String>) {
        let (secrets, net) = match self
            .secrets(wallet)
            .and_then(|s| Ok((s, self.wallets.get(wallet)?.network())))
        {
            Ok(x) => x,
            Err(e) => return self.finish(call, failed(e), None),
        };
        let kdf = self.wallets.kdf();
        self.work(
            call,
            "Deriving the new keys…",
            move || {
                let p = (!pw.is_empty()).then_some(pw.as_str());
                wallets::rekey(&secrets, net, p, kdf)
            },
            move |d, call, r| {
                let res = r.and_then(|(key, vault)| {
                    let w = d.wallets.get_mut(wallet)?;
                    w.key = key;
                    w.vault = vault;
                    Ok(SaveJob {
                        call,
                        path: w.path.clone(),
                        data: Box::new(w.file_data()?),
                        key: w.key.clone(),
                        ok: Response::PasswordChanged {
                            encrypted: w.encrypted(),
                        },
                        shown: true,
                    })
                });
                match res {
                    Ok(job) => {
                        let encrypted =
                            matches!(job.ok, Response::PasswordChanged { encrypted: true });
                        let msg = if encrypted {
                            "Password set."
                        } else {
                            "Encryption removed."
                        };
                        d.write_shown(job, result(true, msg), PASSWORD_NOT_WRITTEN);
                    }
                    Err(e) => d.finish(call, failed(e), None),
                }
            },
        );
    }

    // ---- seed

    fn show_seed(&mut self, call: u64, wallet: WalletId) -> Result<(), String> {
        self.bring_to_front();
        self.unlocked(
            call,
            wallet,
            "Unlock to show the seed of",
            move |d, call| {
                // Every seed of the wallet: (fingerprint, words or none).
                let seeds = match d.secrets(wallet).and_then(|s| {
                    let secp = bitcoin::secp256k1::Secp256k1::new();
                    let mut v = Vec::new();
                    // A BIP32 master, or an old Electrum seed's keys.
                    if let Some(fp) = s.fingerprint() {
                        v.push((
                            fp.to_string(),
                            s.mnemonic.as_ref().map(|w| w.to_string()),
                            s.electrum.map(|t| t.name().to_string()),
                        ));
                    }
                    for m in &s.more {
                        v.push((
                            m.master.fingerprint(&secp).to_string(),
                            m.mnemonic.as_ref().map(|w| w.to_string()),
                            m.electrum.map(|t| t.name().to_string()),
                        ));
                    }
                    if v.is_empty() {
                        Err("this wallet has no seed".to_string())
                    } else {
                        Ok(v)
                    }
                }) {
                    Ok(v) => Zeroizing::new(v),
                    Err(e) => return d.finish(call, failed(e), None),
                };
                let mut pages = vec![warn(text(
                    "BACKUP",
                    "Seed words",
                    "Make sure nobody can see the screen.\nWrite each word down on paper.",
                ))];
                let several = seeds.len() > 1;
                for (k, (fp, words, kind)) in seeds.iter().enumerate() {
                    let which = if several {
                        format!("SEED {} [{fp}] · ", k + 1)
                    } else {
                        String::new()
                    };
                    let Some(words) = words else {
                        pages.push(text(
                            &format!("{which}NO WORDS"),
                            "Shamir shares",
                            "This seed came from Shamir\nshares: they are its backup.\nThe signer cannot show them.",
                        ));
                        continue;
                    };
                    if let Some(t) = kind.as_deref().and_then(electrum::SeedType::parse) {
                        let legacy = t == electrum::SeedType::Old;
                        let p = text(
                            &format!("{which}ELECTRUM{}", if legacy { " · LEGACY" } else { "" }),
                            t.label(),
                            "Restore it in Electrum, or in\nGallium as an Electrum seed:\nas BIP39 the same words\ngive other keys.",
                        );
                        pages.push(if legacy { warn(p) } else { p });
                    }
                    let words: Zeroizing<Vec<String>> =
                        Zeroizing::new(words.split_whitespace().map(String::from).collect());
                    let n = words.len();
                    for (i, w) in words.iter().enumerate() {
                        pages.push(Page {
                            big: w.as_str().into(),
                            body: "never type these into a computer".into(),
                            ..page(WORD, &format!("{which}WORD {} OF {n}", i + 1))
                        });
                    }
                }
                d.pages(call, pages, |d, call| {
                    d.finish(
                        call,
                        Response::SeedShown,
                        Some(result(true, "Seed hidden.")),
                    )
                });
            },
        )
    }

    // ---- accounts and keys

    fn add_account(
        &mut self,
        call: u64,
        wallet: WalletId,
        script_type: String,
        account: u32,
        path: Option<String>,
    ) -> Result<(), String> {
        let t = ScriptType::parse(&script_type).ok_or("unknown script type")?;
        let path = path.map(|p| wallets::parse_path(&p)).transpose()?;
        self.unlocked(
            call,
            wallet,
            "Unlock to add an account to",
            move |d, call| {
                let r = (|| {
                    let secrets = d.secrets(wallet)?;
                    if let Some(t) = secrets.electrum {
                        return Err(format!("an {} has one account, as in Electrum", t.label()));
                    }
                    let w = d.wallets.get_mut(wallet)?;
                    let mut wallet = w.wallet()?;
                    let kc = match path {
                        Some((p, dp)) => wallet.add_account_path(
                            &format!("{} m/{p}", t.short()),
                            dp,
                            t,
                            &secrets,
                        ),
                        None => wallet.add_account(t, account, &secrets),
                    }
                    .map_err(|e| e.to_string())?;
                    gallium_hw::proof::Proof::new(&wallet, &[kc], None)
                        .and_then(|p| gallium_hw::proof::with_secrets(&[p], &secrets))
                        .map_err(|e| format!("signing test: {e}"))?;
                    let snap = wallet.snapshot("signer");
                    let k = snap
                        .keychains
                        .get(kc as usize)
                        .ok_or("account not created")?
                        .clone();
                    let ids = key_ids(&WalletData {
                        keychains: vec![k.clone()],
                        ..snap
                    })?;
                    w.allow(ids);
                    let s = |v: Option<String>| v.ok_or("incomplete account");
                    Ok::<_, String>(Response::Account {
                        name: k.name,
                        xpub: s(k.xpub)?,
                        path: s(k.path)?,
                        fingerprint: s(k.fingerprint)?,
                        script_type: s(k.script_type)?,
                    })
                })();
                match r {
                    Ok(res) => d.finish(call, res, Some(result(true, "Account added."))),
                    Err(e) => d.finish(call, failed(e), None),
                }
            },
        )
    }

    fn import_keys(
        &mut self,
        call: u64,
        wallet: WalletId,
        keys: Vec<String>,
        script_types: Vec<String>,
    ) -> Result<(), String> {
        if keys.len() > MAX_IMPORT {
            return Err(format!("import 1 to {MAX_IMPORT} keys at a time"));
        }
        let types = script_types
            .iter()
            .map(|s| ScriptType::parse_single(s).ok_or("unknown script type"))
            .collect::<Result<Vec<_>, _>>()?;
        if types.is_empty() {
            return Err("choose at least one address type".into());
        }
        if !self.wallets.get(wallet)?.wallet()?.is_key_wallet() {
            return Err("private keys go only into a wallet of private keys".into());
        }
        if keys.is_empty() {
            // Typed on the signer, never in the main app.
            let w = self.wallets.get(wallet)?;
            let chain = Chain::parse(&w.public().chain).ok_or("unknown network")?;
            self.bring_to_front();
            self.ask_key(
                call,
                chain,
                Vec::new(),
                None,
                Box::new(move |d, call, keys| {
                    let wifs: Vec<String> = keys.iter().map(|k| k.to_wif()).collect();
                    let mut keys = keys;
                    for k in &mut keys {
                        k.inner.non_secure_erase();
                    }
                    if let Err(e) = d.import_confirmed(call, wallet, wifs, types) {
                        d.finish(call, failed(e), None);
                    }
                }),
            );
            return Ok(());
        }
        self.import_confirmed(call, wallet, keys, types)
    }

    /// A new random key for a wallet of private keys: shown for its backup
    /// with its address, then added like an import.
    fn new_key(&mut self, call: u64, wallet: WalletId, script_type: &str) -> Result<(), String> {
        let t = ScriptType::parse_single(script_type).ok_or("unknown script type")?;
        let w = self.wallets.get(wallet)?;
        if !w.wallet()?.is_key_wallet() {
            return Err("new keys go only into a wallet of private keys".into());
        }
        let name = w.name().to_string();
        let chain = Chain::parse(&w.public().chain).ok_or("unknown network")?;
        let net = chain.network();
        let sk = loop {
            let mut b = Zeroizing::new([0u8; 32]);
            getrandom::fill(b.as_mut())
                .map_err(|e| format!("no randomness from the system: {e}"))?;
            if let Ok(sk) = bitcoin::secp256k1::SecretKey::from_slice(b.as_ref()) {
                break sk;
            }
        };
        let mut key = bitcoin::PrivateKey::new(sk, net);
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let addr = t
            .address(&secp, &key.public_key(&secp), net)
            .ok_or("this address type needs another key")?
            .to_string();
        let wif = Zeroizing::new(key.to_wif());
        key.inner.non_secure_erase();
        let pages = vec![
            warn(text(
                "NEW KEY",
                "Back it up",
                &format!(
                    "Next: the new private key.\nWrite it down, unseen. It is\nnot in older backups of\n{name}."
                ),
            )),
            address(
                "NEW KEY",
                "Private key",
                &wif,
                "Whoever has it can take\nthe coins sent to it.",
                false,
            ),
            address("NEW KEY", "Its address", &addr, t.label(), false),
        ];
        self.bring_to_front();
        self.pages(call, pages, move |d, call| {
            let r = d.unlocked(
                call,
                wallet,
                "Unlock to add the new key to",
                move |d, call| match d.do_import(wallet, std::slice::from_ref(&*wif), &[t]) {
                    Ok((list, job)) => {
                        let ok = list.iter().any(|k| k.pubkey.is_some());
                        let job = SaveJob {
                            call,
                            ok: Response::Imported { keys: list },
                            ..job
                        };
                        let msg = if ok { "Key added." } else { "Not added." };
                        d.write_shown(job, result(ok, msg), KEYS_NOT_WRITTEN);
                    }
                    Err(e) => d.finish(call, failed(e), None),
                },
            );
            if let Err(e) = r {
                d.finish(call, failed(e), None);
            }
        });
        Ok(())
    }

    /// The import, once the keys are known: confirm, unlock, add.
    fn import_confirmed(
        &mut self,
        call: u64,
        wallet: WalletId,
        keys: Vec<String>,
        types: Vec<ScriptType>,
    ) -> Result<(), String> {
        let keys = Zeroizing::new(keys);
        let name = self.wallets.get(wallet)?.name().to_string();
        let n = keys.len();
        let confirm = warn(text(
            "IMPORT KEYS",
            &format!("{n} key{}", if n == 1 { "" } else { "s" }),
            &format!(
                "into {name}\n\nOnly import keys you made\nyourself: whoever else knows\nthem can take these coins."
            ),
        ));
        self.bring_to_front();
        self.pages(call, vec![confirm], move |d, call| {
            let r = d.unlocked(
                call,
                wallet,
                "Unlock to import keys into",
                move |d, call| match d.do_import(wallet, &keys, &types) {
                    Ok((list, job)) => {
                        let ok = list.iter().filter(|k| k.pubkey.is_some()).count();
                        let job = SaveJob {
                            call,
                            ok: Response::Imported { keys: list },
                            ..job
                        };
                        let msg = format!("Imported {ok} of {} keys.", keys.len());
                        d.write_shown(job, result(ok > 0, &msg), KEYS_NOT_WRITTEN);
                    }
                    Err(e) => d.finish(call, failed(e), None),
                },
            );
            if let Err(e) = r {
                d.finish(call, failed(e), None);
            }
        });
        Ok(())
    }

    /// Adds the keys to the vault; returns each key's outcome and the file
    /// write that stores the vault.
    fn do_import(
        &mut self,
        wallet: WalletId,
        keys: &[String],
        types: &[ScriptType],
    ) -> Result<(Vec<Imported>, SaveJob), String> {
        let mut secrets = self.secrets(wallet)?;
        let w = self.wallets.get_mut(wallet)?;
        let mut wallet = w.wallet()?;
        let before = wallet.keychains().len();
        let mut list = Vec::new();
        for k in keys {
            list.push(match wallet.import_wif(k, types, 0, &mut secrets) {
                Ok(id) => Imported {
                    pubkey: match &wallet.keychains()[id as usize].kind {
                        gallium_core::keys::KeychainKind::Imported { pubkey, .. } => {
                            Some(pubkey.to_string())
                        }
                        _ => None,
                    },
                    error: None,
                },
                Err(e) => Imported {
                    pubkey: None,
                    error: Some(e.to_string()),
                },
            });
        }
        let snap = wallet.snapshot("signer");
        let added: Vec<KeyId> = key_ids(&snap)?.into_iter().skip(before).collect();
        w.allow(added);
        let sd = secrets.to_data(w.network());
        w.vault.update(&sd, None)?;
        // The file lists the new keys too, not only the vault: if the
        // app's next save never comes (the signer restarts first), the
        // keys and their addresses are still the wallet's.
        let mut data = w.file_data()?;
        data.keychains
            .extend(snap.keychains.iter().skip(before).cloned());
        let job = SaveJob {
            call: 0,
            path: w.path.clone(),
            data: Box::new(data),
            key: w.key.clone(),
            ok: Response::Saved,
            shown: false,
        };
        Ok((list, job))
    }

    /// Private keys of some addresses: confirmed once on the device
    /// (hold ✓), then listed in the export window. Nothing goes back to
    /// the app but the count.
    fn export_keys(
        &mut self,
        call: u64,
        wallet: WalletId,
        addresses: Vec<String>,
    ) -> Result<(), String> {
        // A refusal stays on the screen (✕ and why), not just in the app.
        if let Err(e) = self.export_keys_checked(call, wallet, addresses) {
            self.bring_to_front();
            self.finish(call, failed(e), None);
        }
        Ok(())
    }

    fn export_keys_checked(
        &mut self,
        call: u64,
        wallet: WalletId,
        addresses: Vec<String>,
    ) -> Result<(), String> {
        if addresses.is_empty() {
            return Err("no addresses to export".into());
        }
        if addresses.len() > MAX_EXPORT {
            return Err(format!("at most {MAX_EXPORT} keys at a time"));
        }
        let w = self.wallets.get(wallet)?;
        let name = w.name().to_string();
        let net = w.network();
        let restored = w.wallet()?;
        // Each address: ours, and whether its key is here.
        let mut ids = Vec::new();
        for s in &addresses {
            let a = bitcoin::Address::from_str(s.trim())
                .map_err(|e| format!("{s}: {e}"))?
                .require_network(net)
                .map_err(|e| format!("{s}: {e}"))?;
            let info = restored
                .addr_by_spk(&a.script_pubkey())
                .ok_or_else(|| format!("{a} is not an address of this wallet"))?;
            ids.push((info.id, a.to_string()));
        }
        let here = ids
            .iter()
            .filter(|(id, _)| restored.can_export_key(*id))
            .count();
        if here == 0 {
            return Err(if ids.len() == 1 {
                "the signer does not hold this address's key (hardware wallet, multisig or watched)"
                    .into()
            } else {
                "the signer holds none of these keys (hardware wallet, multisig or watched)".into()
            });
        }
        let what = if here == 1 {
            "1 private key".to_string()
        } else {
            format!("{here} private keys")
        };
        let pages = vec![
            warn(text(
                "EXPORT KEYS",
                &what,
                &format!(
                    "of {name}\n\nWhoever gets them can take\nthe coins. They open in a\nwindow here, to copy."
                ),
            )),
            Page {
                big: "Export".into(),
                body: what.as_str().into(),
                ..page(HOLD, "EXPORT?")
            },
        ];
        self.bring_to_front();
        self.pages(call, pages, move |d, call| {
            let r = d.unlocked(call, wallet, "Unlock to export keys of", move |d, call| {
                let secrets = match d.secrets(wallet) {
                    Ok(s) => s,
                    Err(e) => return d.finish(call, failed(e), None),
                };
                let mut list = Zeroizing::new(String::new());
                let mut count = 0u32;
                for (id, a) in &ids {
                    match restored.export_key(*id, &secrets) {
                        Some(k) => {
                            count += 1;
                            list.push_str(&format!("{a}  {}\n", k.as_str()));
                        }
                        None => list.push_str(&format!("{a}  (no key on this signer)\n")),
                    }
                }
                drop(secrets);
                let summary = format!(
                    "{count} key{} · {} address{}",
                    if count == 1 { "" } else { "s" },
                    ids.len(),
                    if ids.len() == 1 { "" } else { "es" }
                );
                crate::export::open(&name, &summary, &list);
                d.finish(
                    call,
                    Response::KeysExported { count },
                    Some(result(
                        count > 0,
                        &format!("{summary}\nin the window “private\nkeys”. Close it when done."),
                    )),
                );
            });
            if let Err(e) = r {
                d.finish(call, failed(e), None);
            }
        });
        Ok(())
    }

    // ---- signing

    fn sign_message(
        &mut self,
        call: u64,
        wallet: WalletId,
        addr: String,
        message: String,
    ) -> Result<(), String> {
        if message.len() > MAX_MESSAGE {
            return Err(format!("messages are limited to {MAX_MESSAGE} bytes"));
        }
        let w = self.wallets.get(wallet)?;
        let a = bitcoin::Address::from_str(addr.trim())
            .map_err(|e| e.to_string())?
            .require_network(w.network())
            .map_err(|e| e.to_string())?;
        let restored = w.wallet()?;
        let info = restored
            .addr_by_spk(&a.script_pubkey())
            .ok_or("not an address of this wallet (or not saved yet)")?;
        let (id, origin) = (info.id, path_of(&restored, info));
        let first: String = message
            .lines()
            .next()
            .unwrap_or("")
            .chars()
            .take(80)
            .collect();
        let summary = format!("“{first}” with {a}");
        if let Some(dev) = restored.hardware().map(str::to_string) {
            return self.sign_message_on_device(
                call, wallet, &dev, restored, id, a, origin, message, summary,
            );
        }
        let pages = vec![
            text("SIGN MESSAGE", "", &message),
            address("WITH ADDRESS", "", &a.to_string(), &origin, true),
            hold("Sign message", "BIP-137 signature"),
        ];
        self.bring_to_front();
        self.unlocked(
            call,
            wallet,
            "Unlock to sign a message with",
            move |d, call| {
                d.pages(call, pages, move |d, call| {
                    let r = d.secrets(wallet).and_then(|s| {
                        restored
                            .sign_message(id, &message, &s)
                            .map_err(|e| e.to_string())
                    });
                    match r {
                        Ok(signature) => d.approved(
                            call,
                            wallet,
                            Approval {
                                time: now(),
                                kind: ApprovalKind::Message,
                                txid: None,
                                sent: 0,
                                fee: 0,
                                summary,
                            },
                            Response::MessageSigned { signature },
                            result(true, "Signed.\nSent back to the wallet."),
                        ),
                        Err(e) => d.finish(call, failed(e), None),
                    }
                });
            },
        )
    }

    /// A message for a hardware wallet to sign: shown here, then checked
    /// and signed on the device; its signature is checked against the
    /// address before it goes back.
    #[allow(clippy::too_many_arguments)]
    fn sign_message_on_device(
        &mut self,
        call: u64,
        wallet: WalletId,
        dev: &str,
        restored: gallium_core::wallet::Wallet,
        id: gallium_core::wallet::AddrId,
        a: bitcoin::Address,
        origin: String,
        message: String,
        summary: String,
    ) -> Result<(), String> {
        crate::hw::check_on(dev)?;
        let name = gallium_core::types::device_name(dev);
        if let Some(p) = gallium_hw_qr::profile(dev) {
            return self
                .sign_message_by_qr(call, wallet, p, restored, id, a, origin, message, summary);
        }
        let driver = crate::hw::wallet_driver(dev, restored.demo)?
            .ok_or(format!("message signing with {name} comes later"))?;
        let info = restored.addr(id);
        let script_type = info.script_type;
        let (fp, path) = restored.keychains()[info.keychain as usize]
            .full_path(info.path)
            .ok_or("this address has no path on the device")?;
        let net = self.wallets.get(wallet)?.network();
        let pages = vec![
            text("SIGN MESSAGE", "", &message),
            address("WITH ADDRESS", "", &a.to_string(), &origin, true),
            text(
                &format!("SIGN ON {}", name.to_uppercase()),
                "Sign message",
                &format!("BIP-137 signature\n\n✓ sends it to {name};\ncheck it there and confirm."),
            ),
        ];
        self.bring_to_front();
        self.pages(call, pages, move |d, call| {
            let name = driver.name();
            let bytes = message.clone().into_bytes();
            d.on_device(
                call,
                driver,
                Some(fp),
                "Check the message and\naddress on its screen,\nthen confirm there.".into(),
                move |dr, ui| dr.sign_message(net, script_type, &path, &bytes, ui),
                move |d, call, r| {
                    let sig = r
                        .map_err(|e| hw_failed(name, e))
                        .and_then(|(recid, compact)| {
                            restored
                                .message_signature(id, &message, recid, &compact, net)
                                .map_err(|e| failed(format!("{name}'s signature: {e}")))
                        });
                    match sig {
                        Ok(signature) => d.approved(
                            call,
                            wallet,
                            Approval {
                                time: now(),
                                kind: ApprovalKind::Message,
                                txid: None,
                                sent: 0,
                                fee: 0,
                                summary,
                            },
                            Response::MessageSigned { signature },
                            result(
                                true,
                                &format!("Signed on {name}.\nSent back to the wallet."),
                            ),
                        ),
                        Err(res) => d.finish(call, res, None),
                    }
                },
            )
        });
        Ok(())
    }

    /// Message signing on an air-gapped QR device. Passport: the request
    /// goes out as a plain-text code, `signmessage <path> ascii:<message>`
    /// (as Sparrow sends it; Coldcard Q the same), and the device's answer comes back as a
    /// plain-text code of the base64 signature. Keycard Shell: UR codes,
    /// `btc-sign-request` and `btc-signature`. Either way the signature is
    /// checked against the address before it goes to the wallet.
    #[allow(clippy::too_many_arguments)]
    fn sign_message_by_qr(
        &mut self,
        call: u64,
        wallet: WalletId,
        p: &'static gallium_hw_qr::Profile,
        restored: gallium_core::wallet::Wallet,
        id: gallium_core::wallet::AddrId,
        a: bitcoin::Address,
        origin: String,
        message: String,
        summary: String,
    ) -> Result<(), String> {
        use gallium_hw_qr::Messages;
        let name = p.name;
        let info = restored.addr(id);
        if info.script_type == ScriptType::P2tr {
            return Err(format!(
                "{name} signs taproot messages with BIP-322, which comes later"
            ));
        }
        if !message
            .chars()
            .all(|c| c == '\n' || (' '..='~').contains(&c))
        {
            return Err(format!(
                "{name} signs plain ASCII messages only (letters, digits, punctuation, newlines)"
            ));
        }
        if p.codes == gallium_hw_qr::Codes::Bbqr
            && let Some(rule) = gallium_core::device::coldcard_message_problem(message.as_bytes())
        {
            return Err(format!("{name} signs messages of {rule}"));
        }
        if message.len() > MAX_QR_MESSAGE {
            return Err(format!(
                "messages for {name} are limited to {MAX_QR_MESSAGE} characters (one QR code)"
            ));
        }
        let (fp, path) = restored.keychains()[info.keychain as usize]
            .full_path(info.path)
            .ok_or("this address has no path on the device")?;
        let mut request = [0u8; 16];
        let codes = match p.messages {
            Messages::Text => {
                let path = path.to_string();
                vec![crate::qr::coarse(&format!(
                    "signmessage m/{} ascii:{message}",
                    path.trim_start_matches("m/").replace('\'', "h")
                ))]
            }
            Messages::Request => {
                getrandom::fill(&mut request)
                    .map_err(|e| format!("no randomness from the system: {e}"))?;
                scan::message_images(p, &request, &message, fp, &path)?
            }
        };
        let net = self.wallets.get(wallet)?.network();
        let pages = vec![
            text("SIGN MESSAGE", "", &message),
            address("WITH ADDRESS", "", &a.to_string(), &origin, true),
        ];
        self.bring_to_front();
        self.pages(call, pages, move |d, call| {
            let hint = format!(
                "On {name}: {}, scan\nthis. ✓ when it shows\nits signature.",
                p.sign_message
            );
            d.show_codes(
                call,
                &format!("SIGN ON {}", name.to_uppercase()),
                &hint,
                codes,
                move |d, call| {
                    d.scan_text(
                        call,
                        &format!("{}'S SIGNATURE", name.to_uppercase()),
                        &format!("Show {name}'s signature\ncode to the camera."),
                        move |d, call, kind, data| {
                            let sig = match p.messages {
                                Messages::Text if kind == "text" => restored
                                    .message_signature_text(
                                        id,
                                        &message,
                                        &String::from_utf8_lossy(&data),
                                        net,
                                    )
                                    .map_err(|e| e.to_string()),
                                Messages::Request if kind == "btc-signature" => {
                                    gallium_hw_qr::ur::message_signature(&kind, &data, &request)
                                        .map_err(|e| e.to_string())
                                        .and_then(|raw| {
                                            restored
                                                .message_signature_raw(id, &message, &raw, net)
                                                .map_err(|e| e.to_string())
                                        })
                                }
                                _ => Err(format!("a {kind} code, not a signature")),
                            }
                            .map_err(|e| failed(format!("{name}'s signature: {e}")));
                            match sig {
                                Ok(signature) => d.approved(
                                    call,
                                    wallet,
                                    Approval {
                                        time: now(),
                                        kind: ApprovalKind::Message,
                                        txid: None,
                                        sent: 0,
                                        fee: 0,
                                        summary,
                                    },
                                    Response::MessageSigned { signature },
                                    result(
                                        true,
                                        &format!("Signed on {name}.\nSent back to the wallet."),
                                    ),
                                ),
                                Err(res) => d.finish(call, res, None),
                            }
                        },
                    )
                },
            )
        });
        Ok(())
    }

    /// Shows an address the signer derives itself, with a QR code. With
    /// the keys unlocked it also proves the address is spendable by them.
    fn show_address(
        &mut self,
        call: u64,
        wallet: WalletId,
        addr: String,
        on_device: bool,
        key: Option<String>,
    ) -> Result<(), String> {
        let w = self.wallets.get(wallet)?;
        let a = bitcoin::Address::from_str(addr.trim())
            .map_err(|e| e.to_string())?
            .require_network(w.network())
            .map_err(|e| e.to_string())?;
        let restored = w.wallet()?;
        let info = restored
            .addr_by_spk(&a.script_pubkey())
            .ok_or("not an address of this wallet (or not saved yet)")?;
        let kc = &restored.keychains()[info.keychain as usize];
        let proven = match w.secrets() {
            Some(Ok(secrets)) => {
                let secp = bitcoin::secp256k1::Secp256k1::new();
                kc.private_key(&secp, info.path, &secrets)
                    .map(|mut k| {
                        let ok = Some(k.public_key(&secp)) == info.pubkey;
                        k.inner.non_secure_erase();
                        ok
                    })
                    .unwrap_or(false)
            }
            _ => false,
        };
        let title = match info.path {
            AddrPath::Derived { change: true, .. } => "CHANGE ADDRESS",
            AddrPath::Derived { .. } => "RECEIVE ADDRESS",
            AddrPath::Imported => "IMPORTED KEY",
            AddrPath::Watched => "WATCHED ADDRESS",
        };
        let comp = restored
            .compartment(info.compartment)
            .map(|c| c.name.clone())
            .unwrap_or_default();
        let mut body = format!(
            "{} · {}\ncompartment {comp}",
            info.script_type.label(),
            path_of(&restored, info)
        );
        if !info.label.is_empty() {
            body.push_str(&format!("\n“{}”", info.label));
        }
        if info.pubkey.is_none() {
            body.push_str("\nwatch-only: no key");
        } else if restored.is_watch_only() {
            body.push_str("\nwatch-only: from the xpub");
        } else if !proven {
            body.push_str("\nfrom the xpub; unlock to prove");
        }
        let s = a.to_string();
        if let Some(fp) = key {
            return self.multisig_address_on_device(call, &restored, kc, info, s, &fp, w.network());
        }
        if on_device {
            return self.address_to_device(call, &restored, kc, info, s, title, &body, w.network());
        }
        let mut pages = vec![
            address(title, "", &s, &body, proven),
            Page {
                qr: crate::qr::image(&s),
                body: "scan to pay this address".into(),
                ..page(QR, "QR")
            },
        ];
        // A USB device's own address, to compare on its screen.
        let on_device = restored
            .device
            .as_deref()
            .and_then(|d| crate::hw::wallet_driver(d, restored.demo).ok().flatten())
            .zip(kc.full_path(info.path));
        if let Some((driver, (fp, path))) = on_device {
            let (net, script_type, name) = (w.network(), info.script_type, driver.name());
            pages.push(text(
                &format!("ON {}", name.to_uppercase()),
                "Compare",
                &format!("✓ shows this address\non {name} too."),
            ));
            self.bring_to_front();
            self.pages(call, pages, move |d, call| {
                d.address_on_device(call, driver, net, script_type, fp, path, s)
            });
            return Ok(());
        }
        self.bring_to_front();
        self.pages(call, pages, |d, call| {
            d.reply(call, Response::AddressShown);
            d.flow = None;
            d.result_up.set(true);
            d.dismissed();
        });
        Ok(())
    }

    /// An address straight to the wallet's hardware wallet: a USB one
    /// shows it on its own screen (and the signer checks it is the same);
    /// a QR one gets it as a QR code for its Verify Address, then the
    /// address and its path to compare with what the device says.
    #[allow(clippy::too_many_arguments)]
    fn address_to_device(
        &mut self,
        call: u64,
        restored: &gallium_core::wallet::Wallet,
        kc: &gallium_core::keys::Keychain,
        info: &gallium_core::wallet::AddressInfo,
        s: String,
        title: &str,
        body: &str,
        net: bitcoin::Network,
    ) -> Result<(), String> {
        let id = restored
            .device
            .as_deref()
            .ok_or("this wallet is not on a hardware wallet")?;
        if let Some(driver) = crate::hw::wallet_driver(id, restored.demo)? {
            let (fp, path) = kc
                .full_path(info.path)
                .ok_or("this address has no path on the device")?;
            self.bring_to_front();
            self.address_on_device(call, driver, net, info.script_type, fp, path, s);
            return Ok(());
        }
        let p = gallium_hw_qr::profile(id).ok_or(format!(
            "{} cannot show addresses",
            gallium_core::types::device_name(id)
        ))?;
        let name = p.name;
        if kc
            .full_path(info.path)
            .is_some_and(|(_, path)| !p.verifies(&path))
        {
            return Err(format!(
                "{name} finds only addresses of its first Bitcoin account (mainnet, account 0)"
            ));
        }
        let pages = vec![
            Page {
                qr: crate::qr::image(&s),
                body: p.verify_steps(false).into(),
                ..page(QR, &format!("VERIFY ON {}", name.to_uppercase()))
            },
            address(
                title,
                "",
                &s,
                &format!("{body}\n\n{name} should say it is\nits own, at this path."),
                false,
            ),
        ];
        self.bring_to_front();
        self.pages(call, pages, |d, call| {
            d.reply(call, Response::AddressShown);
            d.flow = None;
            d.result_up.set(true);
            d.dismissed();
        });
        Ok(())
    }

    /// A multisig address on the hardware wallet holding key `fp`.
    #[allow(clippy::too_many_arguments)]
    fn multisig_address_on_device(
        &mut self,
        call: u64,
        restored: &gallium_core::wallet::Wallet,
        kc: &gallium_core::keys::Keychain,
        info: &gallium_core::wallet::AddressInfo,
        s: String,
        fp: &str,
        net: bitcoin::Network,
    ) -> Result<(), String> {
        let policy = kc.policy().ok_or("not a multisig address")?.clone();
        let AddrPath::Derived { change, index } = info.path else {
            return Err("not a multisig address".into());
        };
        let dev = restored
            .key_devices
            .get(fp)
            .ok_or("that key is not on a hardware wallet")?;
        if let Some(p) = gallium_hw_qr::profile(dev) {
            crate::hw::check_on(dev)?;
            let name = p.name;
            let body = format!(
                "{} · {}\n{}\n\n{name} [{fp}] should\nfind it in its multisig.",
                policy.size(),
                policy.script_type.label(),
                path_of(restored, info)
            );
            let pages = vec![
                Page {
                    qr: crate::qr::image(&s),
                    body: p.verify_steps(true).into(),
                    ..page(QR, &format!("VERIFY ON {}", name.to_uppercase()))
                },
                address("MULTISIG ADDRESS", "", &s, &body, false),
            ];
            self.bring_to_front();
            self.pages(call, pages, |d, call| {
                d.reply(call, Response::AddressShown);
                d.flow = None;
                d.result_up.set(true);
                d.dismissed();
            });
            return Ok(());
        }
        let driver = crate::hw::wallet_driver(dev, restored.demo)?.ok_or(format!(
            "this signer cannot talk to {}",
            gallium_core::types::device_name(dev)
        ))?;
        let name = restored.name.clone();
        let holder = fingerprint(Some(fp))?;
        self.bring_to_front();
        self.on_device_address(call, driver, holder, s, move |dr, ui| {
            dr.show_multisig_address(
                net,
                gallium_hw::Multisig {
                    name: &name,
                    policy: &policy,
                },
                change,
                index,
                ui,
            )
        });
        Ok(())
    }

    fn sign_psbt(
        &mut self,
        call: u64,
        wallet: WalletId,
        psbt: String,
        key: Option<String>,
    ) -> Result<(), String> {
        let psbt = Psbt::from_str(psbt.trim()).map_err(|e| format!("PSBT: {e}"))?;
        self.bring_to_front();
        if let Some(fp) = key {
            let dev = self
                .wallets
                .get(wallet)?
                .wallet()?
                .key_devices
                .get(&fp)
                .cloned();
            if let Some(id) = dev.as_deref().and_then(gallium_core::types::key_file_id) {
                let id = id.to_string();
                self.key_file_unlocked(
                    call,
                    wallet,
                    id.clone(),
                    Some(fp.clone()),
                    "Unlock to sign with".into(),
                    Box::new(move |d, call| d.sign_here(call, wallet, psbt, Some(id))),
                );
                return Ok(());
            }
            return self.sign_with_device_key(call, wallet, psbt, &fp);
        }
        if let Some(dev) = self.wallets.get(wallet)?.wallet()?.hardware() {
            return self.sign_on_device(call, wallet, psbt, dev);
        }
        self.unlocked(call, wallet, "Unlock to sign with", move |d, call| {
            d.sign_here(call, wallet, psbt, None)
        })
    }

    /// Reviews and signs with keys on this signer: the wallet's (its vault
    /// and its own key file), or only those of its key file `file`.
    fn sign_here(&mut self, call: u64, wallet: WalletId, psbt: Psbt, file: Option<String>) {
        match self.review(wallet, &psbt, None, file.as_deref()) {
            Ok((review, violations)) if !violations.is_empty() => {
                let why = violations
                    .iter()
                    .map(|v| v.title().to_lowercase())
                    .collect::<Vec<_>>()
                    .join(", ");
                self.pages(call, refusal_pages(&review, &violations), move |d, call| {
                    d.finish(
                        call,
                        failed(format!("refused by the signer's policy: {why}")),
                        Some(result(
                            false,
                            "Refused by this wallet's policy.\nNothing was signed.",
                        )),
                    )
                })
            }
            Ok((review, _)) => self.pages(call, review_pages(&review), move |d, call| {
                let mut psbt = psbt;
                let r = d.signing_secrets(wallet, file.as_deref()).and_then(|s| {
                    let net = d.wallets.get(wallet)?.network();
                    gallium_core::device::sign(&mut psbt, &s, net).map_err(|e| e.to_string())
                });
                match r {
                    Ok(0) => d.finish(call, failed("no input of this wallet to sign"), None),
                    Ok(_) => {
                        let approval = Approval {
                            time: now(),
                            kind: ApprovalKind::Transaction,
                            txid: Some(psbt.unsigned_tx.compute_txid().to_string()),
                            sent: review.sending(),
                            fee: review.fee,
                            summary: tx_summary(&review),
                        };
                        let done = if file.is_some() {
                            "Signed with the key file.\nSent back to the wallet."
                        } else {
                            "Signed.\nSent back to the wallet."
                        };
                        d.approved(
                            call,
                            wallet,
                            approval,
                            Response::PsbtSigned {
                                psbt: psbt.to_string(),
                            },
                            result(true, done),
                        )
                    }
                    Err(e) => d.finish(call, failed(e), None),
                }
            }),
            Err(e) => self.finish(call, failed(e), None),
        }
    }

    /// The secrets to sign with: the wallet's, or one key file's.
    fn signing_secrets(
        &self,
        wallet: WalletId,
        file: Option<&str>,
    ) -> Result<gallium_core::secrets::Secrets, String> {
        match file {
            None => self.secrets(wallet),
            Some(id) => self
                .wallets
                .get(wallet)?
                .key_file_secrets(id)
                .ok_or("the key file is locked")?,
        }
    }

    // -------------------------------------------------------- air-gapped devices

    /// Opens the camera and reads QR codes until one whole UR message is
    /// in, then `then` with its type and bytes. ✕ stops it (rejected).
    fn scan(
        &mut self,
        call: u64,
        p: &gallium_hw_qr::Profile,
        title: &str,
        hint: &str,
        then: impl FnOnce(&mut Device, u64, String, Vec<u8>) + 'static,
    ) {
        self.scan_with(call, title, hint, p.plain(), then)
    }

    /// Like [`Device::scan`], and a single plain-text code (not UR) is an
    /// answer too: `then` gets kind "text" and its bytes.
    fn scan_text(
        &mut self,
        call: u64,
        title: &str,
        hint: &str,
        then: impl FnOnce(&mut Device, u64, String, Vec<u8>) + 'static,
    ) {
        self.scan_with(call, title, hint, true, then)
    }

    fn scan_with(
        &mut self,
        call: u64,
        title: &str,
        hint: &str,
        plain: bool,
        then: impl FnOnce(&mut Device, u64, String, Vec<u8>) + 'static,
    ) {
        let live = match scan::Live::start(|| with_device(|d| d.scan_tick())) {
            Ok(l) => l,
            Err(e) => return self.finish(call, failed(format!("camera: {e}")), None),
        };
        let step = ScanStep {
            live: Some(live),
            reader: gallium_hw_qr::ur::Scanner::new(),
            title: title.into(),
            hint: hint.into(),
            progress: String::new(),
            problem: String::new(),
            picture: slint::Image::default(),
            restarted: false,
            plain,
            then: Box::new(then),
        };
        self.show(LED_WAITING, vec![step.page()]);
        self.flow = Some(Flow {
            call,
            step: Step::Scan(Box::new(step)),
        });
        self.bring_to_front();
    }

    /// A few times a second while scanning: the newest picture, and the
    /// codes read from it.
    fn scan_tick(&mut self) {
        let (call, mut s) = match self.flow.take() {
            Some(Flow {
                call,
                step: Step::Scan(s),
            }) => (call, s),
            other => {
                self.flow = other;
                return;
            }
        };
        if !s.restarted && s.live.as_ref().is_some_and(|l| l.needs_restart()) {
            s.restarted = true;
            drop_later(s.live.take());
            match scan::Live::start(|| with_device(|d| d.scan_tick())) {
                Ok(l) => s.live = Some(l),
                Err(e) => return self.finish(call, failed(format!("camera: {e}")), None),
            }
        }
        let Some(live) = s.live.as_mut() else {
            return self.finish(call, failed("camera stopped"), None);
        };
        let (picture, codes) = live.poll();
        if let Some(p) = picture {
            s.picture = p;
        }
        for c in codes {
            let t = c.trim();
            let part = gallium_hw_qr::bbqr::is(t)
                || t.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("ur:"));
            if s.plain && !part {
                if t.len() > MAX_TEXT_CODE {
                    s.problem = "code too long".into();
                    continue;
                }
                drop_later(s.live.take());
                return (s.then)(self, call, "text".into(), t.as_bytes().to_vec());
            }
            match s.reader.receive(&c) {
                Ok(gallium_hw_qr::ur::Progress::Complete) => {
                    let (kind, data) = s
                        .reader
                        .message()
                        .map(|(t, m)| (t.to_string(), m.to_vec()))
                        .unwrap_or_default();
                    drop_later(s.live.take());
                    return (s.then)(self, call, kind, data);
                }
                Ok(gallium_hw_qr::ur::Progress::Part { done, seen, total }) => {
                    s.progress = format!("{done} of {total} parts");
                    // Mixed codes count only once they combine: show that
                    // reading goes on while the parts stand still.
                    s.problem = if seen > done {
                        format!("{seen} codes read")
                    } else {
                        String::new()
                    };
                }
                Err(e) => s.problem = e.to_string(),
            }
        }
        let p = s.page();
        let pages = self.ui.get_pages();
        if pages.row_count() == 1 {
            pages.set_row_data(0, crate::spoken::page(p));
        }
        self.flow = Some(Flow {
            call,
            step: Step::Scan(s),
        });
    }

    /// One page with a QR code for a device's camera, animated through
    /// `codes` when there are several; ✓ continues with `then`.
    fn show_codes(
        &mut self,
        call: u64,
        title: &str,
        body: &str,
        codes: Vec<slint::Image>,
        then: impl FnOnce(&mut Device, u64) + 'static,
    ) {
        // With its words: the pictures after the first are set from it.
        let first = crate::spoken::page(Page {
            qr: codes.first().cloned().unwrap_or_default(),
            body: body.into(),
            ..page(BIG_QR, title)
        });
        self.pages(call, vec![first.clone()], then);
        if codes.len() > 1 {
            let ui = self.ui.as_weak();
            let mut i = 0;
            let t = slint::Timer::default();
            t.start(slint::TimerMode::Repeated, QR_FRAME, move || {
                i = (i + 1) % codes.len();
                if let Some(ui) = ui.upgrade() {
                    let pages = ui.get_pages();
                    if pages.row_count() == 1 {
                        pages.set_row_data(
                            0,
                            Page {
                                qr: codes[i].clone(),
                                ..first.clone()
                            },
                        );
                    }
                }
            });
            *self.anim.borrow_mut() = Some(t);
        }
    }

    /// Reads a hardware wallet's accounts and keeps them like a seed
    /// (public keys only): a QR device's export with the camera, or a USB
    /// device's keys from its driver.
    fn device_accounts(
        &mut self,
        call: u64,
        device: &str,
        network: &str,
        via: Option<gallium_pipe::Via>,
    ) -> Result<(), String> {
        let via = hw_via(device, via)?;
        let chain = Chain::parse(network).ok_or("unknown network")?;
        self.room_to_hold()?;
        crate::hw::check_on(device)?;
        if let Some(p) = gallium_hw_qr::profile(device) {
            return self.qr_accounts(call, p, chain);
        }
        let driver = crate::hw::driver(device).ok_or(format!("unknown device {device:?}"))?;
        let (id, name) = (driver.id(), driver.name());
        let wanted = first_accounts();
        let net = chain.network();
        self.on_device_via(
            call,
            driver.clone(),
            None,
            via,
            "Confirm on the device\nif it asks.".into(),
            move |dr, ui| dr.accounts(net, &wanted, ui),
            move |d, call, r| match r {
                Ok(accounts) if accounts.is_empty() => {
                    d.finish(call, failed(format!("{name} gave no accounts")), None)
                }
                Ok(accounts) => d.device_read(
                    call,
                    id,
                    name,
                    accounts,
                    chain,
                    &update_note(&*driver),
                    driver.uses_passphrase(),
                ),
                Err(e) => d.finish(call, hw_failed(name, e), None),
            },
        );
        Ok(())
    }

    /// A device's accounts from its own export files, which came by the
    /// app: they are compared with the device by their first addresses when
    /// the wallet is made ([`Device::create_from_seed`]).
    fn export_accounts(
        &mut self,
        call: u64,
        device: &str,
        network: &str,
        files: &[String],
    ) -> Result<(), String> {
        let chain = Chain::parse(network).ok_or("unknown network")?;
        self.room_to_hold()?;
        let name = exporting(device)?;
        let accounts = gallium_hw_qr::ur::export_accounts(files, chain.network())
            .map_err(|e| format!("{name}'s export file: {e}"))?;
        self.device_read(call, device, &name, accounts, chain, FROM_FILE, None);
        if let Some((_, h)) = self.held.last_mut()
            && let Some(dev) = h.device.as_mut()
        {
            dev.from_file = true;
        }
        Ok(())
    }

    /// A device's multisig key at `path` from its own export files.
    fn export_key(
        &mut self,
        call: u64,
        device: &str,
        network: &str,
        path: &str,
        files: &[String],
    ) -> Result<(), String> {
        let chain = Chain::parse(network).ok_or("unknown network")?;
        let (_, path) = wallets::parse_path(path)?;
        let name = exporting(device)?;
        let k = export_key(files, &path, chain.network())
            .map_err(|e| format!("{name}'s export file: {e}"))?;
        let body = format!(
            "The multisig key of\n{name} [{}]\nfrom its file.",
            k.fingerprint
        );
        self.finish(
            call,
            Response::SeedKey { key: k.expr() },
            Some(result(true, &body)),
        );
        Ok(())
    }

    /// More accounts of a kept seed: at once, or read from its hardware
    /// wallet and kept with the others.
    fn read_accounts(
        &mut self,
        call: u64,
        seed: SeedId,
        specs: &[AccountSpec],
        via: Option<gallium_pipe::Via>,
    ) -> Result<(), String> {
        let held = self.free_seed(seed)?;
        let wanted = wallets::wanted_accounts(specs)?;
        let Some(dev) = &held.device else {
            let accounts = held.accounts_at(&wanted)?;
            self.reply(call, Response::Accounts { accounts });
            return Ok(());
        };
        let via = hw_via(&dev.id, via)?;
        crate::hw::check_on(&dev.id)?;
        if gallium_hw_qr::profile(&dev.id).is_some() {
            return Err("export more accounts on the device and scan them".into());
        }
        let driver = crate::hw::driver(&dev.id).ok_or(format!("unknown device {:?}", dev.id))?;
        let name = driver.name();
        let net = held.chain.network();
        let fp =
            bitcoin::bip32::Fingerprint::from_str(&held.fingerprint).map_err(|e| e.to_string())?;
        self.on_device_via(
            call,
            driver,
            Some(fp),
            via,
            "Confirm on the device\nif it asks.".into(),
            move |dr, ui| dr.accounts(net, &wanted, ui),
            move |d, call, r| {
                let kept = r.map_err(|e| hw_failed(name, e)).and_then(|accounts| {
                    d.held
                        .iter_mut()
                        .find(|(id, _)| *id == seed)
                        .ok_or("the signer no longer has these accounts: read them again".into())
                        .and_then(|(_, h)| h.add_device_accounts(accounts))
                        .map_err(failed)
                });
                match kept {
                    Ok(accounts) => {
                        let page = result(true, &format!("{} more read.", accounts.len()));
                        d.finish(call, Response::Accounts { accounts }, Some(page))
                    }
                    Err(e) => d.finish(call, e, None),
                }
            },
        );
        Ok(())
    }

    fn qr_accounts(
        &mut self,
        call: u64,
        p: &'static gallium_hw_qr::Profile,
        chain: Chain,
    ) -> Result<(), String> {
        let name = p.name;
        let intro = text(
            &name.to_uppercase(),
            &format!("Connect {name}"),
            &format!(
                "On {name}: {}\n\n✓ opens the camera here.",
                p.export_on(chain.network())
            ),
        );
        self.bring_to_front();
        self.pages(call, vec![intro], move |d, call| {
            d.scan(
                call,
                p,
                &format!("SCAN {}", name.to_uppercase()),
                &format!("Hold up {name}'s\nQR code."),
                move |d, call, kind, data| match gallium_hw_qr::ur::accounts(
                    &kind,
                    &data,
                    chain.network(),
                ) {
                    Ok(accounts) => d.device_read(call, p.id, name, accounts, chain, "", None),
                    Err(e) => d.finish(call, failed(format!("{name}'s export: {e}")), None),
                },
            )
        });
        Ok(())
    }

    /// A device's accounts are in: kept like a seed, sent to the app to
    /// look up.
    #[allow(clippy::too_many_arguments)]
    fn device_read(
        &mut self,
        call: u64,
        id: &str,
        name: &str,
        accounts: Vec<gallium_core::device::Account>,
        chain: Chain,
        note: &str,
        asks_passphrase: Option<bool>,
    ) {
        let held = HeldSeed::from_device(id, accounts, chain, crate::hw::is_emulated(id));
        let fingerprint = held.fingerprint.clone();
        let keys = held.device_keys();
        let n = keys.len();
        let seed = self.hold(held);
        let page = read_page(n, name, &fingerprint, note);
        self.finish(
            call,
            Response::SeedReady {
                seed,
                fingerprint,
                passphrase: false,
                accounts: keys,
                electrum: None,
                asks_passphrase,
            },
            Some(page),
        )
    }

    /// A wallet whose keys are on a hardware wallet: the signer reviews
    /// (from the accounts' public keys, policy included), then the device
    /// signs (QR codes both ways, or over USB) and the signer keeps only
    /// signatures for the transaction it reviewed.
    fn sign_on_device(
        &mut self,
        call: u64,
        wallet: WalletId,
        psbt: Psbt,
        dev: &str,
    ) -> Result<(), String> {
        crate::hw::check_on(dev)?;
        let qr = gallium_hw_qr::profile(dev);
        if let Some(p) = qr {
            // Said before the review, not after it.
            p.request(&psbt)?;
        }
        let demo = self.wallets.get(wallet)?.wallet()?.demo;
        let driver = match qr {
            Some(_) => None,
            None => Some(crate::hw::wallet_driver(dev, demo)?.ok_or(format!(
                "this signer cannot talk to {} (device {dev:?})",
                gallium_core::types::device_name(dev)
            ))?),
        };
        let (review, violations) = self.review(wallet, &psbt, None, None)?;
        if !violations.is_empty() {
            let why = violations
                .iter()
                .map(|v| v.title().to_lowercase())
                .collect::<Vec<_>>()
                .join(", ");
            self.pages(call, refusal_pages(&review, &violations), move |d, call| {
                d.finish(
                    call,
                    failed(format!("refused by the signer's policy: {why}")),
                    Some(result(
                        false,
                        "Refused by this wallet's policy.\nNothing was signed.",
                    )),
                )
            });
            return Ok(());
        }
        let name = gallium_core::types::device_name(dev).to_string();
        let mut pages = review_pages(&review);
        // The last page is hold-to-sign; here ✓ hands it to the device.
        if let Some(last) = pages.pop() {
            let how = if qr.is_some() {
                format!("✓ shows it to {name}\nas QR codes.")
            } else {
                format!("✓ sends it to {name};\nconfirm there.")
            };
            pages.push(text(
                &format!("SIGN ON {}", name.to_uppercase()),
                &last.big,
                &format!("{}\n\n{how}", last.body),
            ));
        }
        if let Some(driver) = driver {
            let w = self.wallets.get(wallet)?;
            let net = w.network();
            let fp = w.wallet()?.device_accounts().first().map(|a| a.fingerprint);
            self.pages(call, pages, move |d, call| {
                let mut signed = psbt.clone();
                let name = driver.name();
                d.on_device(
                    call,
                    driver,
                    fp,
                    "Check the amounts and\naddresses on its screen,\nthen confirm there.".into(),
                    move |dr, ui| dr.sign(&mut signed, net, ui).map(|_| signed),
                    move |d, call, r| match r {
                        Ok(signed) => d.device_signed(call, wallet, psbt, &signed, &review, name),
                        Err(e) => d.finish(call, hw_failed(name, e), None),
                    },
                )
            });
            return Ok(());
        }
        let p = qr.expect("a QR device");
        self.pages(call, pages, move |d, call| {
            d.sign_by_qr(call, wallet, psbt, review, p)
        });
        Ok(())
    }

    /// The reviewed `psbt` to a QR device as animated codes, its signed
    /// copy read back with the camera; only its signatures for the
    /// reviewed transaction are kept ([`Device::device_signed`]).
    fn sign_by_qr(
        &mut self,
        call: u64,
        wallet: WalletId,
        psbt: Psbt,
        review: gallium_core::device::Review,
        p: &'static gallium_hw_qr::Profile,
    ) {
        let name = p.name;
        let codes = match p.request(&psbt).and_then(|b| scan::psbt_images(p, &b)) {
            Ok(c) => c,
            Err(e) => return self.finish(call, failed(e), None),
        };
        let change = psbt
            .unsigned_tx
            .output
            .iter()
            .zip(&review.outputs)
            .any(|(o, r)| r.ours.is_some() && p.shows_change(&o.script_pubkey));
        let hint = format!(
            "{name}: {}{}\n✓ once it shows its own.",
            p.sign,
            if change {
                "\nIt lists change as a payment."
            } else {
                ""
            }
        );
        let title = format!("SCAN WITH {}", name.to_uppercase());
        self.show_codes(call, &title, &hint, codes, move |d, call| {
            d.scan(
                call,
                p,
                "READ SIGNED",
                &format!("Hold up {name}'s\nsigned QR code."),
                move |d, call, kind, data| match gallium_hw_qr::signed(&kind, &data, &psbt) {
                    Ok(signed) => d.device_signed(call, wallet, psbt, &signed, &review, name),
                    Err(e) => d.finish(call, failed(e), None),
                },
            )
        });
    }

    /// A multisig wallet's key `fp` on a hardware wallet signs: the signer
    /// reviews the transaction as that key's (policy included), the device
    /// checks it on its own screen and signs, and only its signatures for
    /// the reviewed transaction are kept.
    fn sign_with_device_key(
        &mut self,
        call: u64,
        wallet: WalletId,
        psbt: Psbt,
        fp: &str,
    ) -> Result<(), String> {
        let restored = self.wallets.get(wallet)?.wallet()?;
        let dev = restored
            .key_devices
            .get(fp)
            .cloned()
            .ok_or("that key is not on a hardware wallet of this wallet")?;
        let qr = gallium_hw_qr::profile(&dev);
        let driver = match qr {
            Some(p) => {
                crate::hw::check_on(&dev)?;
                p.request(&psbt)?;
                None
            }
            None => Some(
                crate::hw::wallet_driver(&dev, restored.demo)?.ok_or(format!(
                    "this signer cannot talk to {} (device {dev:?})",
                    gallium_core::types::device_name(&dev)
                ))?,
            ),
        };
        // The multisig the inputs spend, with that key (a wallet may have
        // several, say native and nested).
        let secp = bitcoin::secp256k1::Secp256k1::verification_only();
        let spends = |p: &gallium_core::multisig::Policy| {
            psbt.inputs.iter().any(|i| {
                i.bip32_derivation.values().any(|(f, path)| {
                    p.locate(*f, path).is_some_and(|(c, n)| {
                        p.witness_script(&secp, c, n).as_ref() == i.witness_script.as_ref()
                    })
                })
            })
        };
        let policy = restored
            .keychains()
            .iter()
            .filter_map(|k| k.policy())
            .find(|p| p.keys.iter().any(|k| k.fingerprint.to_string() == fp) && spends(p))
            .cloned()
            .ok_or("no input of this wallet's multisig with that key")?;
        let key = policy
            .keys
            .iter()
            .find(|k| k.fingerprint.to_string() == fp)
            .ok_or("no such key")?;
        let account = gallium_core::device::AccountXpub {
            fingerprint: key.fingerprint,
            path: key.path.clone(),
            xpub: key.xpub,
        };
        let (review, violations) = self.review(wallet, &psbt, Some(&account), None)?;
        if !violations.is_empty() {
            let why = violations
                .iter()
                .map(|v| v.title().to_lowercase())
                .collect::<Vec<_>>()
                .join(", ");
            self.pages(call, refusal_pages(&review, &violations), move |d, call| {
                d.finish(
                    call,
                    failed(format!("refused by the signer's policy: {why}")),
                    Some(result(
                        false,
                        "Refused by this wallet's policy.\nNothing was signed.",
                    )),
                )
            });
            return Ok(());
        }
        let name = gallium_core::types::device_name(&dev);
        let mut pages = review_pages(&review);
        if let Some(last) = pages.pop() {
            let how = if qr.is_some() {
                format!("✓ shows it to {name}\nas QR codes.")
            } else {
                format!("✓ sends it to {name};\nconfirm there.")
            };
            pages.push(text(
                &format!("SIGN ON {}", name.to_uppercase()),
                &last.big,
                &format!("{}\n\nkey [{fp}] of {}\n{how}", last.body, policy.size()),
            ));
        }
        let Some(driver) = driver else {
            let p = qr.expect("a QR device");
            self.pages(call, pages, move |d, call| {
                d.sign_by_qr(call, wallet, psbt, review, p)
            });
            return Ok(());
        };
        let name = driver.name();
        let net = self.wallets.get(wallet)?.network();
        let wname = restored.name.clone();
        let holder = fingerprint(Some(fp))?;
        self.pages(call, pages, move |d, call| {
            let mut signed = psbt.clone();
            d.on_device(
                call,
                driver,
                holder,
                "Check the amounts and\naddresses on its screen,\nthen confirm there.".into(),
                move |dr, ui| {
                    let ms = gallium_hw::Multisig {
                        name: &wname,
                        policy: &policy,
                    };
                    dr.sign_multisig(&mut signed, net, ms, ui).map(|_| signed)
                },
                move |d, call, r| match r {
                    Ok(signed) => d.device_signed(call, wallet, psbt, &signed, &review, name),
                    Err(e) => d.finish(call, hw_failed(name, e), None),
                },
            )
        });
        Ok(())
    }

    /// The device's signed PSBT is back: its signatures go into the one
    /// reviewed (only if it is the same transaction), then the approval is
    /// logged and the PSBT sent.
    fn device_signed(
        &mut self,
        call: u64,
        wallet: WalletId,
        mut psbt: Psbt,
        signed: &Psbt,
        review: &gallium_core::device::Review,
        name: &str,
    ) {
        if let Err(i) = gallium_hw::check_signatures(signed) {
            return self.finish(
                call,
                failed(format!(
                    "{name}'s signature for input {i} does not fit: refused"
                )),
                None,
            );
        }
        match gallium_core::device::take_signatures(&mut psbt, signed) {
            Ok(0) => self.finish(
                call,
                failed(format!("{name} signed nothing (was it the right wallet?)")),
                None,
            ),
            Ok(_) => {
                let approval = Approval {
                    time: now(),
                    kind: ApprovalKind::Transaction,
                    txid: Some(psbt.unsigned_tx.compute_txid().to_string()),
                    sent: review.sending(),
                    fee: review.fee,
                    summary: tx_summary(review),
                };
                self.approved(
                    call,
                    wallet,
                    approval,
                    Response::PsbtSigned {
                        psbt: psbt.to_string(),
                    },
                    result(
                        true,
                        &format!("Signed on {name}.\nSent back to the wallet."),
                    ),
                )
            }
            Err(e) => self.finish(call, failed(e.to_string()), None),
        }
    }

    // -------------------------------------------------------- USB devices

    /// The signing test (`gallium_hw::proof`) of an open wallet's
    /// device, or of the one (or the key file) holding multisig key `key`: it signs for
    /// made-up coins at the first addresses, and only whether that
    /// worked goes to the app.
    fn test_signing(
        &mut self,
        call: u64,
        wallet: WalletId,
        key: Option<String>,
    ) -> Result<(), String> {
        let w = self.wallets.get(wallet)?.wallet()?;
        if let Some(fp) = &key
            && let Some(id) = w
                .key_devices
                .get(fp)
                .and_then(|d| gallium_core::types::key_file_id(d))
        {
            let (id, fp) = (id.to_string(), fp.clone());
            self.bring_to_front();
            let intro = test_page("key file", &fp);
            self.pages(call, vec![intro], move |d, call| {
                let file = id.clone();
                d.key_file_unlocked(
                    call,
                    wallet,
                    file,
                    Some(fp.clone()),
                    "Unlock to test".into(),
                    Box::new(move |d, call| match d.test_key_file(wallet, &id, &fp) {
                        Ok(()) => d.test_passed(call, "The key file", ""),
                        Err(e) => d.finish(call, failed(e), None),
                    }),
                );
            });
            return Ok(());
        }
        let dev = match &key {
            Some(fp) => w.key_devices.get(fp).map(String::as_str),
            None => w.hardware(),
        }
        .filter(|d| gallium_core::types::is_hardware(d))
        .ok_or("that key is not on a hardware wallet of this wallet")?
        .to_string();
        crate::hw::check_on(&dev)?;
        let fp = match &key {
            Some(fp) => fp.clone(),
            None => w
                .device_accounts()
                .first()
                .map(|a| a.fingerprint.to_string())
                .ok_or("no account to test")?,
        };
        let holder = fingerprint(key.as_deref())?;
        let intro = test_page(gallium_core::types::device_name(&dev), &fp);
        if let Some(p) = gallium_hw_qr::profile(&dev) {
            let proofs = gallium_hw::proof::Proof::all(&w, holder, false)?;
            self.bring_to_front();
            self.pages(call, vec![intro], move |d, call| {
                d.test_by_qr(call, proofs, p, 0)
            });
            return Ok(());
        }
        let driver = crate::hw::wallet_driver(&dev, w.demo)?.ok_or(format!(
            "this signer cannot talk to {}",
            gallium_core::types::device_name(&dev)
        ))?;
        let proofs = gallium_hw::proof::Proof::all(&w, holder, driver.blind())?;
        let ms = w.name.clone();
        let tested = fingerprint(Some(&fp))?;
        self.bring_to_front();
        self.pages(call, vec![intro], move |d, call| {
            let name = driver.name();
            d.on_device(
                call,
                driver.clone(),
                tested,
                "A test payment back to\nthis wallet, never sent.\nConfirm there.".into(),
                move |dr, ui| gallium_hw::proof::on_device(dr, &proofs, &ms, ui),
                move |d, call, r| match r {
                    Ok(()) => d.test_passed(call, name, &update_note(&*driver)),
                    Err(e) => d.finish(call, hw_failed(name, e), None),
                },
            )
        });
        Ok(())
    }

    /// Whether unlocked key file `id` signs as multisig key `fp`.
    fn test_key_file(&self, wallet: WalletId, id: &str, fp: &str) -> Result<(), String> {
        let secrets = self.signing_secrets(wallet, Some(id))?;
        let w = self.wallets.get(wallet)?.wallet()?;
        let proofs = gallium_hw::proof::Proof::all(&w, fingerprint(Some(fp))?, true)?;
        gallium_hw::proof::with_secrets(&proofs, &secrets)
    }

    fn test_passed(&mut self, call: u64, name: &str, note: &str) {
        self.finish(
            call,
            Response::SigningTested,
            Some(result(
                true,
                &format!("{name} can sign\nfor this wallet.{note}"),
            )),
        )
    }

    /// The signing test on a QR device, from the `i`th transaction on:
    /// each is shown as codes and its signed one read with the camera.
    fn test_by_qr(
        &mut self,
        call: u64,
        proofs: Vec<gallium_hw::proof::Proof>,
        p: &'static gallium_hw_qr::Profile,
        i: usize,
    ) {
        let Some(proof) = proofs.get(i) else {
            return self.test_passed(call, p.name, "");
        };
        let codes = match p
            .request(&proof.psbt)
            .and_then(|b| scan::psbt_images(p, &b))
        {
            Ok(c) => c,
            Err(e) => return self.finish(call, failed(e), None),
        };
        let n = match proofs.len() {
            1 => String::new(),
            all => format!(" ({} of {all})", i + 1),
        };
        let hint = format!(
            "{}: {}\nA test{n}, never sent.\n✓ once it shows its own.",
            p.name, p.sign
        );
        let title = format!("TEST ON {}", p.name.to_uppercase());
        self.show_codes(call, &title, &hint, codes, move |d, call| {
            d.scan(
                call,
                p,
                "READ SIGNED",
                &format!("Hold up {}'s\nsigned QR code.", p.name),
                move |d, call, kind, data| {
                    let r = gallium_hw_qr::signed(&kind, &data, &proofs[i].psbt)
                        .and_then(|signed| proofs[i].check(&signed));
                    match r {
                        Ok(()) => d.test_by_qr(call, proofs, p, i + 1),
                        Err(e) => d.finish(call, failed(e), None),
                    }
                },
            )
        });
    }

    /// Runs `job` with a USB device's driver on a worker thread; the
    /// screen follows what the device waits for, ✕ stops it, and `done`
    /// gets the result here. `confirm`: what to check when the device asks.
    /// `wallet`: the master fingerprint of the wallet this is for (None:
    /// one read from the device), for devices with several passphrases.
    fn on_device<T: Send + 'static>(
        &mut self,
        call: u64,
        driver: Arc<dyn gallium_hw::Driver>,
        wallet: Option<bitcoin::bip32::Fingerprint>,
        confirm: String,
        job: impl FnOnce(&dyn gallium_hw::Driver, &dyn gallium_hw::Ui) -> Result<T, gallium_hw::Error>
        + Send
        + 'static,
        done: impl FnOnce(&mut Device, u64, Result<T, gallium_hw::Error>) + 'static,
    ) {
        self.on_device_via(call, driver, wallet, None, confirm, job, done)
    }

    /// [`Device::on_device`], connected the way the user chose, if they did.
    #[allow(clippy::too_many_arguments)]
    fn on_device_via<T: Send + 'static>(
        &mut self,
        call: u64,
        driver: Arc<dyn gallium_hw::Driver>,
        wallet: Option<bitcoin::bip32::Fingerprint>,
        via: Option<gallium_hw::Via>,
        confirm: String,
        job: impl FnOnce(&dyn gallium_hw::Driver, &dyn gallium_hw::Ui) -> Result<T, gallium_hw::Error>
        + Send
        + 'static,
        done: impl FnOnce(&mut Device, u64, Result<T, gallium_hw::Error>) + 'static,
    ) {
        let name = driver.name();
        let job = move |ui: &dyn gallium_hw::Ui| {
            job(&*driver, ui).map_err(|e| match (e, driver.old_firmware()) {
                (gallium_hw::Error::Device(m), Some(old)) => gallium_hw::Error::Device(format!(
                    "{m}. Its firmware {} is old: update it with {}",
                    old.version, old.app
                )),
                (e, _) => e,
            })
        };
        self.on_worker_via(call, name, wallet, via, confirm, job, done);
    }

    /// Runs `job` (a device's work, e.g. a SATSCARD's) on a worker thread
    /// as [`Device::on_device`] does, the screen naming it `name`.
    fn on_worker<T: Send + 'static>(
        &mut self,
        call: u64,
        name: &'static str,
        wallet: Option<bitcoin::bip32::Fingerprint>,
        confirm: String,
        job: impl FnOnce(&dyn gallium_hw::Ui) -> Result<T, gallium_hw::Error> + Send + 'static,
        done: impl FnOnce(&mut Device, u64, Result<T, gallium_hw::Error>) + 'static,
    ) {
        self.on_worker_via(call, name, wallet, None, confirm, job, done)
    }

    #[allow(clippy::too_many_arguments)]
    fn on_worker_via<T: Send + 'static>(
        &mut self,
        call: u64,
        name: &'static str,
        wallet: Option<bitcoin::bip32::Fingerprint>,
        via: Option<gallium_hw::Via>,
        confirm: String,
        job: impl FnOnce(&dyn gallium_hw::Ui) -> Result<T, gallium_hw::Error> + Send + 'static,
        done: impl FnOnce(&mut Device, u64, Result<T, gallium_hw::Error>) + 'static,
    ) {
        let cancel = Arc::new(AtomicBool::new(false));
        self.show(
            LED_WAITING,
            vec![hw_page(name, &gallium_hw::Prompt::Working, &confirm)],
        );
        self.flow = Some(Flow {
            call,
            step: Step::Hardware(Box::new(HwStep {
                name,
                confirm,
                cancel: cancel.clone(),
                answer: None,
                choice: None,
                only_yes: false,
                steps: Vec::new(),
                bluetooth: false,
                nfc: false,
                done: Box::new(move |d, call, r| {
                    let r = *r
                        .downcast::<Result<T, gallium_hw::Error>>()
                        .expect("driver result type");
                    done(d, call, r)
                }),
            })),
        });
        self.bring_to_front();
        std::thread::spawn(move || {
            let ui = crate::hw::Relay {
                call,
                cancel,
                wallet,
                via,
            };
            let r: Box<dyn Any + Send> = Box::new(no_panic(name, || job(&ui)));
            let _ = slint::invoke_from_event_loop(move || {
                with_device(|d| match d.flow.take() {
                    Some(Flow {
                        call: c,
                        step: Step::Hardware(h),
                    }) if c == call => (h.done)(d, call, r),
                    other => d.flow = other,
                })
            });
        });
    }

    /// A driver needs something typed here: shows the page for it; what
    /// is entered goes to `tx` (dropped, the driver gives up, if the call
    /// is no longer running).
    pub fn hw_ask(
        &mut self,
        call: u64,
        what: gallium_hw::Ask,
        tx: std::sync::mpsc::Sender<Zeroizing<String>>,
    ) {
        use gallium_hw::Ask;
        let Some(Flow {
            call: c,
            step: Step::Hardware(h),
        }) = &mut self.flow
        else {
            return;
        };
        if *c != call {
            return;
        }
        let name = h.name;
        h.choice = None;
        h.answer = Some(tx);
        let page = match what {
            Ask::PinGrid => Page {
                body: format!("Click where {name}\nshows the PIN's digits.").into(),
                ..page(PIN_GRID, "PIN")
            },
            Ask::Passphrase => password(
                "PASSPHRASE",
                &format!("{name}'s passphrase.\nEmpty: the standard wallet."),
                None,
            ),
            Ask::PairingCode => password(
                "PAIRING",
                &format!("Type the 6 digits\n{name} shows."),
                None,
            ),
            Ask::CardCode { again } => password(
                "CODE",
                &format!("{name}'s code (CVC):\nthe digits on its back."),
                again.then_some("wrong code, try again"),
            ),
            Ask::AccessCode { again } => password(
                "ACCESS CODE",
                &format!("{name}'s access code:\nthe one set in its app."),
                again.then_some("wrong code, try again"),
            ),
            Ask::Passcode { again } => password(
                "PASSCODE",
                &format!("{name}'s passcode\nfor signing."),
                again.then_some("wrong code, try again"),
            ),
            Ask::Pin {
                left,
                again,
                unproven,
            } => pin_page(name, left, again, unproven),
        };
        self.ui.set_password(SharedString::new());
        self.show(LED_ALERT, vec![page]);
        self.bluetooth_light();
        self.bring_to_front();
    }

    /// The driver call `call`, if it is the one running.
    fn hw_running(&mut self, call: u64) -> Option<&mut HwStep> {
        match &mut self.flow {
            Some(Flow {
                call: c,
                step: Step::Hardware(h),
            }) if *c == call => Some(h),
            _ => None,
        }
    }

    /// A driver has the user pick one of several: its place goes to `tx`
    /// (dropped, the driver gives up, if the call is no longer running).
    pub fn hw_choose(
        &mut self,
        call: u64,
        what: &gallium_hw::Question,
        tx: std::sync::mpsc::Sender<usize>,
    ) {
        let Some(h) = self.hw_running(call) else {
            return;
        };
        h.choice = Some(tx);
        h.only_yes = false;
        self.show(LED_ALERT, vec![choice_page(what)]);
        self.bluetooth_light();
    }

    /// The computer's code for a device being paired with it; ✓, that the
    /// device shows it too, goes to `tx` (dropped as in
    /// [`Device::hw_choose`]).
    pub fn hw_same_code(
        &mut self,
        call: u64,
        device: &str,
        code: &str,
        tx: std::sync::mpsc::Sender<usize>,
    ) {
        let Some(h) = self.hw_running(call) else {
            return;
        };
        h.choice = Some(tx);
        h.only_yes = true;
        self.show(LED_ALERT, vec![same_code_page(device, code)]);
        self.bluetooth_light();
        self.bring_to_front();
    }

    /// What a driver does now, added to the list shown while it works.
    pub fn hw_step(&mut self, call: u64, what: &'static str) {
        let Some(h) = self.hw_running(call) else {
            return;
        };
        if h.steps.last() != Some(&what) {
            h.steps.push(what);
        }
        h.choice = None;
        self.hw_working();
    }

    pub fn hw_bluetooth(&mut self, call: u64, on: bool) {
        if let Some(h) = self.hw_running(call) {
            h.bluetooth = on;
            self.bluetooth_light();
        }
    }

    /// The page while the driver works.
    fn hw_working(&mut self) {
        let Some(Flow {
            step: Step::Hardware(h),
            ..
        }) = &self.flow
        else {
            return;
        };
        let led = if h.nfc { LED_READING } else { LED_WAITING };
        self.show(led, vec![working_page(h.name, &h.steps)]);
        self.bluetooth_light();
    }

    /// The blue light, as the running driver call has it ([`Device::show`]
    /// turns it off).
    fn bluetooth_light(&self) {
        let on = matches!(
            &self.flow,
            Some(Flow { step: Step::Hardware(h), .. }) if h.bluetooth
        );
        self.ui.set_bluetooth(on);
    }

    /// A driver's prompt, for the call it belongs to (if still running).
    pub fn hw_prompt(&mut self, call: u64, p: gallium_hw::Prompt) {
        use gallium_hw::Prompt;
        let page = match &mut self.flow {
            Some(Flow {
                call: c,
                step: Step::Hardware(h),
            }) if *c == call => {
                if matches!(
                    p,
                    Prompt::Tap | Prompt::NoReader | Prompt::NoReaderService | Prompt::WrongCard(_)
                ) {
                    h.nfc = true;
                }
                h.choice = None;
                if p == Prompt::Working {
                    return self.hw_working();
                }
                hw_page(h.name, &p, &h.confirm)
            }
            _ => return,
        };
        let led = match p {
            // Still looking for the right card after another one.
            Prompt::Tap | Prompt::Delay(_) | Prompt::WrongCard(_) => LED_READING,
            Prompt::Searching { problem: None, .. } => LED_WAITING,
            _ => LED_ALERT,
        };
        self.show(led, vec![page]);
        self.bluetooth_light();
    }

    /// Shows an address of a USB-device wallet on the device, to compare.
    #[allow(clippy::too_many_arguments)]
    fn address_on_device(
        &mut self,
        call: u64,
        driver: Arc<dyn gallium_hw::Driver>,
        net: bitcoin::Network,
        script_type: ScriptType,
        fp: bitcoin::bip32::Fingerprint,
        path: bitcoin::bip32::DerivationPath,
        addr: String,
    ) {
        self.on_device_address(call, driver, Some(fp), addr, move |dr, ui| {
            dr.show_address(net, script_type, &path, ui)
        });
    }

    /// `job` shows `addr` on the device; the signer checks it is the same.
    /// `wallet`: see [`Device::on_device`].
    fn on_device_address(
        &mut self,
        call: u64,
        driver: Arc<dyn gallium_hw::Driver>,
        wallet: Option<bitcoin::bip32::Fingerprint>,
        addr: String,
        job: impl FnOnce(
            &dyn gallium_hw::Driver,
            &dyn gallium_hw::Ui,
        ) -> Result<String, gallium_hw::Error>
        + Send
        + 'static,
    ) {
        let name = driver.name();
        self.on_device(
            call,
            driver,
            wallet,
            format!("Does it show\n{addr}?\nConfirm there."),
            job,
            move |d, call, r| match r {
                Ok(shown) if shown == addr => d.finish(
                    call,
                    Response::AddressShown,
                    Some(result(true, &format!("{name} has\nthe same address."))),
                ),
                Ok(shown) => d.finish(
                    call,
                    failed(format!(
                        "{name} works out another address ({shown}): do not use this one"
                    )),
                    None,
                ),
                Err(e) => d.finish(call, hw_failed(name, e), None),
            },
        );
    }

    /// The review, worked out from the PSBT and the signer's own keys, and
    /// the wallet policy's rules it breaks.
    /// `as_key`: review as this account key alone (a multisig key on a
    /// hardware wallet).
    fn review(
        &self,
        wallet: WalletId,
        psbt: &Psbt,
        as_key: Option<&gallium_core::device::AccountXpub>,
        file: Option<&str>,
    ) -> Result<(gallium_core::device::Review, Vec<Violation>), String> {
        let w = self.wallets.get(wallet)?;
        let restored = w.wallet()?;
        let policies: Vec<_> = restored
            .keychains()
            .iter()
            .filter_map(|k| k.policy().cloned())
            .collect();
        let mut r = if let Some(k) = as_key {
            gallium_core::device::review_accounts(
                psbt,
                std::slice::from_ref(k),
                w.network(),
                &policies,
            )
        } else if restored.hardware().is_some() {
            // The keys are on the device: ours is what its accounts'
            // public keys derive to.
            let accounts = restored.device_accounts();
            gallium_core::device::review_accounts(psbt, &accounts, w.network(), &policies)
        } else {
            let secrets = self.signing_secrets(wallet, file)?;
            gallium_core::device::review_with(psbt, &secrets, w.network(), &policies)
        }
        .map_err(|e| e.to_string())?;
        if r.inputs.iter().all(|i| i.ours.is_none()) {
            return Err("no input of this wallet to sign".into());
        }
        // The PSBT is the app's: its word that an output is ours counts
        // only for addresses in the signer's own copy of the wallet.
        r.only_known(psbt, |spk| restored.addr_by_spk(spk).is_some());
        // Of those addresses, how many there are is the app's word too. (A
        // demo wallet's history is not signed.)
        if !restored.demo && r.outputs.iter().any(|o| o.change) {
            let last = w.last_signed_change(&restored);
            r.mark_far(psbt, |spk| restored.far_change(spk, &last));
        }
        // The compartment of every coin of ours being spent.
        let compartments: Vec<_> = psbt
            .unsigned_tx
            .input
            .iter()
            .zip(&psbt.inputs)
            .filter_map(|(txin, inp)| {
                let op = txin.previous_output;
                let spk = match (&inp.witness_utxo, &inp.non_witness_utxo) {
                    (Some(o), _) => o.script_pubkey.clone(),
                    (None, Some(tx)) => tx.output.get(op.vout as usize)?.script_pubkey.clone(),
                    (None, None) => return None,
                };
                restored.compartment_of_coin(&op, &spk)
            })
            .collect();
        let record = w.record();
        let violations = policy::check(&record.policy, record, &r, &compartments, now());
        Ok((r, violations))
    }

    /// Ends an approved device call: the approval goes into the wallet's
    /// log, and the answer (`res`, the signature) is sent only once the
    /// log is written. Nothing signed leaves the signer unrecorded.
    fn approved(&mut self, call: u64, wallet: WalletId, a: Approval, res: Response, page: Page) {
        crate::approvals::refresh();
        let job = self.wallets.get_mut(wallet).and_then(|w| {
            w.record_mut().record(a);
            Ok(SaveJob {
                call,
                path: w.path.clone(),
                data: Box::new(w.file_data()?),
                key: w.key.clone(),
                ok: res,
                shown: true,
            })
        });
        match job {
            Ok(job) => self.write_shown(job, page, "The signature was not\ngiven to Gallium."),
            Err(e) => self.finish(call, failed(e), None),
        }
    }
}

/// The settings window's view of the device.
impl Device {
    /// The open wallets: id, name, policy and log.
    pub fn records(&self) -> Vec<(WalletId, String, gallium_core::policy::SignerRecord)> {
        self.wallets
            .ids()
            .into_iter()
            .filter_map(|id| {
                let w = self.wallets.get(id).ok()?;
                Some((id, w.name().to_string(), w.record().clone()))
            })
            .collect()
    }

    /// Sets a wallet's policy (typed on the signer's own settings window)
    /// and writes it to the wallet file.
    pub fn set_policy(
        &mut self,
        wallet: WalletId,
        p: gallium_core::policy::Policy,
    ) -> Result<(), String> {
        let w = self.wallets.get_mut(wallet)?;
        w.record_mut().policy = p;
        let job = SaveJob {
            call: 0,
            path: w.path.clone(),
            data: Box::new(w.file_data()?),
            key: w.key.clone(),
            ok: Response::Saved,
            shown: false,
        };
        self.writer
            .send(job)
            .map_err(|_| "writer stopped".to_string())
    }
}

/// Seconds since 1970 on the signer's clock.
/// The screen while a USB device works (see [`gallium_hw::Prompt`]).
pub fn hw_page(name: &str, p: &gallium_hw::Prompt, confirm: &str) -> Page {
    use gallium_hw::Prompt;
    match p {
        // Its USB is off until turned on, and not there before its PIN.
        Prompt::Connect if name == "Coldcard" => text(
            "CONNECT",
            "Plug in Coldcard",
            "Enter its PIN. Its USB\nmust be on: Settings >\nHardware On/Off >\nUSB Port.\n\n✕ stops.",
        ),
        Prompt::Connect => text(
            "CONNECT",
            &format!("Plug in {name}"),
            "Connect it with its\nUSB cable.\n\n✕ stops.",
        ),
        Prompt::Searching { problem, cable } => {
            let cable = if *cable { "A cable works too.\n" } else { "" };
            match problem {
                None => text(
                    "BLUETOOTH",
                    &format!("Looking for {name}"),
                    &format!(
                        "Unlock it. The first time,\nstart pairing in its menu.\n\n{cable}✕ stops."
                    ),
                ),
                Some(why) => warn(text(
                    "BLUETOOTH",
                    &format!("No {name} found"),
                    &format!("{why}.\n\n{cable}✕ stops."),
                )),
            }
        }
        Prompt::Linking(device) => text(
            "BLUETOOTH",
            device,
            "Connecting…\nThe first time, pair it\nwith this computer: the\nsame code on both. If they\nare paired, just wait.",
        ),
        Prompt::Unlock => text(
            "UNLOCK",
            &format!("Unlock {name}"),
            "Enter its PIN or\npassword on the device.\n\n✕ stops.",
        ),
        Prompt::Passphrase => text(
            "PASSPHRASE",
            &format!("On {name}"),
            "Type the wallet's\npassphrase on the device.\n\n✕ stops.",
        ),
        Prompt::Allow => text(
            "ALLOW",
            &format!("On {name}"),
            "It asks whether this\ncomputer may connect.\nAllow it there.",
        ),
        Prompt::OpenApp(app) => text(
            "OPEN APP",
            &format!("On {name}"),
            &format!("Open its {app} app.\n\n✕ stops."),
        ),
        Prompt::Pairing(code) => text(
            "PAIRING",
            "Pairing code",
            &format!("{code}\n\nThe same code on {name}?\nThen confirm there."),
        ),
        Prompt::Working => working_page(name, &[]),
        Prompt::Confirm => text("CONFIRM", &format!("On {name}"), confirm),
        Prompt::NoReader => text(
            "NFC",
            "Plug in a reader",
            "An NFC card reader on USB\n(e.g. ACS ACR1252U).\n\n✕ stops.",
        ),
        Prompt::NoReaderService => text(
            "NFC",
            "No card service",
            "Start the system's smart\ncard service (pcscd).\n\n✕ stops.",
        ),
        Prompt::Tap => text(
            "NFC",
            &format!("Hold {name}"),
            "on the reader, and keep\nit there until done.\n\n✕ stops.",
        ),
        Prompt::WrongCard(found) => text(
            "NFC",
            "Another card",
            &format!("The card on the reader is\n{found}.\nHold {name} there\ninstead. ✕ stops."),
        ),
        Prompt::Delay(n) => text(
            "WAIT",
            &format!("{n} s"),
            &format!("Too many wrong codes:\n{name} makes us wait.\nKeep it on the reader."),
        ),
    }
}

/// Most steps listed at once, the last ones.
const STEPS: usize = 7;

/// The screen while a driver works: what it has done and does now.
pub fn working_page(name: &str, steps: &[&str]) -> Page {
    let from = steps.len().saturating_sub(STEPS);
    let shown = &steps[from..];
    // Lines of one width (no-break spaces), as the page centers them.
    let width = shown.iter().map(|s| s.chars().count()).max().unwrap_or(0);
    let lines: Vec<String> = shown
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let mark = if i + 1 == shown.len() { '▸' } else { '✓' };
            let pad = "\u{a0}".repeat(width - s.chars().count());
            format!("{mark} {s}{pad}")
        })
        .collect();
    if lines.is_empty() {
        return text("DEVICE", "…", &format!("Talking to {name}…"));
    }
    text(
        "DEVICE",
        &format!("Talking to {name}"),
        &format!("\n{}", lines.join("\n")),
    )
}

/// The screen for the code of a device being paired with the computer.
pub fn same_code_page(device: &str, code: &str) -> Page {
    text(
        "PAIRING",
        code,
        &format!(
            "{device}:\nthe same code there?\nThen ✓ here and confirm\nit there too.\n\n✕ stops."
        ),
    )
}

/// Whether the app's request to set switch `id` waits for ✓ on the signer:
/// turning on anything but the Bluetooth window (only something to see), and
/// turning off the screen reader, which takes the signer away from whoever
/// reads it with one. Other switches go off at once.
fn switch_needs_yes(id: &str, on: bool) -> bool {
    if on {
        id != crate::hw::BLUETOOTH_WINDOW
    } else {
        id == crate::hw::SCREEN_READER
    }
}

/// A card's PIN, with the tries it has `left` before it blocks itself, if
/// known; `again` after a wrong one.
pub fn pin_page(name: &str, left: Option<u8>, again: bool, unproven: bool) -> Page {
    let error = match (left, again) {
        (Some(1), true) => Some("wrong PIN: ONE try left".to_string()),
        (Some(1), false) => Some("ONE try left".to_string()),
        (Some(n), true) => Some(format!("wrong PIN, {n} tries left")),
        (None, true) => Some("not a PIN: 6 digits".to_string()),
        (_, false) => None,
    };
    let note = if unproven {
        "WARNING: version 3 cannot\nprove it is the card\nthat takes this PIN."
    } else {
        "Too many wrong ones\nblock the card."
    };
    password(
        "PIN",
        &format!("{name}'s PIN, 6 digits.\n{note}"),
        error.as_deref(),
    )
}

/// The screen for a driver's question.
pub fn choice_page(q: &gallium_hw::Question) -> Page {
    let choices: Vec<crate::Choice> = q
        .choices
        .iter()
        .map(|c| crate::Choice {
            title: c.title.as_str().into(),
            detail: c.detail.as_str().into(),
        })
        .collect();
    Page {
        big: q.title.as_str().into(),
        body: q.note.as_str().into(),
        choices: ModelRc::new(VecModel::from(choices)),
        ..page(CHOICE, "CHOOSE")
    }
}

/// Asks to update the device's firmware, below a result, if it is old.
fn update_note(driver: &dyn gallium_hw::Driver) -> String {
    driver
        .old_firmware()
        .as_ref()
        .map_or(String::new(), old_note)
}

pub fn old_note(o: &gallium_hw::OldFirmware) -> String {
    format!(
        "\n\nIts firmware {} is\nold: update it with\n{}.",
        o.version, o.app
    )
}

/// What a device read by cable or NFC is first asked for: accounts of every
/// single-key type. Its driver passes over what it does not have.
fn first_accounts() -> Vec<(ScriptType, u32)> {
    ScriptType::ALL
        .into_iter()
        .flat_map(|t| (0..LOOKUP_ACCOUNTS).map(move |n| (t, n)))
        .collect()
}

/// Under a file's accounts, in place of what comes next.
const FROM_FILE: &str = "\n\nFrom its file, which\nthe app gave.";

/// The first page of a wallet that signs on `dev`: what to do with its
/// addresses. Keys from a file are not said to be the device's.
fn device_intro(dev: &str, fp: &str, chain: &str, n: usize, qr: bool, from_file: bool) -> String {
    let s = if n == 1 { "" } else { "s" };
    if from_file {
        return format!(
            "{n} account{s} on {chain}\nfrom a file of [{fp}],\ngiven by the app.\n\nCompare each address\nwith {dev}."
        );
    }
    let how = if qr { "Scan" } else { "Compare" };
    format!(
        "Signs on {dev} [{fp}]\non {chain}, {n} account{s}.\n\n{how} each first address\nwith {dev} next."
    )
}

/// A device's `n` accounts are in; `note` ([`old_note`]) in place of what
/// comes next, as both do not fit.
pub fn read_page(n: usize, name: &str, fp: &str, note: &str) -> Page {
    let s = if n == 1 { "" } else { "s" };
    let below = match note {
        "" => "\n\nGallium looks up\ntheir history now.",
        note => note,
    };
    result(
        true,
        &format!("Read {n} account{s} from\n{name} [{fp}].{below}"),
    )
}

/// A driver's error as the answer to the app.
fn hw_failed(name: &str, e: gallium_hw::Error) -> Response {
    match e {
        gallium_hw::Error::Cancelled => Response::Error {
            code: ErrorCode::Rejected,
            message: "rejected on the signer".into(),
        },
        gallium_hw::Error::Declined => Response::Error {
            code: ErrorCode::Rejected,
            message: format!("declined on {name}"),
        },
        gallium_hw::Error::Device(m) => failed(m),
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One line for the approval log: amounts and recipients.
fn tx_summary(r: &gallium_core::device::Review) -> String {
    let short = |a: &str| {
        if a.chars().count() > 16 {
            let head: String = a.chars().take(8).collect();
            let tail: String = a
                .chars()
                .rev()
                .take(6)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            format!("{head}…{tail}")
        } else {
            a.to_string()
        }
    };
    let to: Vec<String> = r
        .outputs
        .iter()
        .filter(|o| o.ours.is_none())
        .map(|o| format!("{} BTC to {}", btc(o.amount), short(&o.address)))
        .collect();
    let what = if to.is_empty() {
        format!("{} BTC to yourself", btc(r.to_self()))
    } else {
        to.join(", ")
    };
    format!("{what}; fee {} sat", r.fee)
}

/// What a transaction the policy refuses shows: what it would do, then
/// each broken rule; ✓ or ✕ end it, nothing is signed.
fn refusal_pages(r: &gallium_core::device::Review, violations: &[Violation]) -> Vec<Page> {
    let mut pages = vec![warn(text(
        "REQUEST",
        "Sign transaction",
        &tx_summary(r).replace("; ", "\n"),
    ))];
    for v in violations {
        pages.push(warn(text(
            "POLICY",
            v.title(),
            &v.explain(|sat| format!("{} BTC", btc(sat))),
        )));
    }
    pages.push(warn(text(
        "NOT SIGNED",
        "Refused",
        "This wallet's policy does not allow it.\nLimits: ≡ menu → Settings… on this device.",
    )));
    pages
}

/// The review screens for a transaction, from the signer's own analysis
/// of the PSBT: payments to others, payments to ourselves, change, fee.
pub(crate) fn review_pages(r: &gallium_core::device::Review) -> Vec<Page> {
    // Payments (someone else's address), payments to ourselves (our
    // own receive addresses, proven by derivation), and change.
    let payments: Vec<_> = r.outputs.iter().filter(|o| o.ours.is_none()).collect();
    let to_self: Vec<_> = r
        .outputs
        .iter()
        .filter(|o| o.ours.is_some() && !o.change)
        .collect();
    let changes: Vec<_> = r.outputs.iter().filter(|o| o.change).collect();
    let mut parts = Vec::new();
    if !payments.is_empty() {
        let n = payments.len();
        parts.push(format!("{n} recipient{}", if n == 1 { "" } else { "s" }));
    }
    if !to_self.is_empty() {
        parts.push("to yourself".to_string());
    }
    if !changes.is_empty() {
        parts.push("change".to_string());
    }
    parts.push("fee".to_string());
    let mut pages = vec![text("REQUEST", "Sign transaction", &parts.join(" · "))];
    let multi = multisig_line(r);
    if let Some(m) = &multi {
        let keys = if m.signing.is_empty() {
            "none (already signed)".to_string()
        } else {
            m.signing
                .iter()
                .map(|f| format!("[{f}]"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        // Every signature it needs, from this one wallet file: one ✓
        // spends, as with a single key.
        let alone = m.before == 0 && m.after >= m.need && m.signing.len() >= 2;
        let body = if alone {
            format!(
                "{} of {} keys must sign.\nAll {} are in this wallet file:\none ✓ signs with each.\nNo safer than one key: keep\nkeys on separate devices.",
                m.need,
                m.keys,
                m.signing.len()
            )
        } else {
            format!(
                "{} of {} keys must sign.\nSigning here: {keys}\nSigned before: {}\n{}",
                m.need,
                m.keys,
                m.before,
                if m.after >= m.need {
                    "Then complete: it can be sent."
                } else {
                    "Another key must sign too."
                }
            )
        };
        let big = if m.signing.len() >= 2 {
            format!("{} keys sign here", m.signing.len())
        } else {
            format!("Signing {} of {}", m.after, m.need)
        };
        let p = text(&format!("MULTISIG {} OF {}", m.need, m.keys), &big, &body);
        pages.push(if m.after >= m.need && !alone {
            p
        } else {
            warn(p)
        });
    }
    if r.foreign_inputs() > 0 {
        pages.push(warn(text(
            "OTHER INPUTS",
            &format!("{} not ours", r.foreign_inputs()),
            "Some inputs belong to someone else.\nThey are not signed here.",
        )));
    }
    let outs: Vec<_> = payments
        .iter()
        .map(|o| (o, false))
        .chain(to_self.iter().map(|o| (o, true)))
        .collect();
    let n = outs.len();
    for (i, (o, own)) in outs.iter().enumerate() {
        let tag = if n > 1 {
            format!(" {}/{n}", i + 1)
        } else {
            String::new()
        };
        let (send, to, note) = if *own {
            (
                format!("TO YOURSELF{tag}"),
                format!("TO (YOURS){tag}"),
                format!("yours: {}", o.ours.as_deref().unwrap_or("")),
            )
        } else {
            (
                format!("SEND{tag}"),
                format!("TO{tag}"),
                match &o.stray {
                    Some(path) => format!(
                        "NOT an address of this wallet:\nno wallet finds coins there.\nYour key at {path}"
                    ),
                    None if o.no_rules => {
                        "Bitcoin has no rules yet for this\nkind of address: anyone could\ntake coins sent there."
                            .to_string()
                    }
                    None => "someone else's address".to_string(),
                },
            )
        };
        pages.push(Page {
            big: btc(o.amount).into(),
            unit: "BTC".into(),
            body: format!("{} sat", o.amount).into(),
            ..page(AMOUNT, &send)
        });
        // Your own address shows its amount too, like change does.
        let amount = if *own {
            format!("{} BTC", btc(o.amount))
        } else {
            String::new()
        };
        let p = address(&to, &amount, &o.address, &note, *own);
        pages.push(if o.stray.is_some() || o.no_rules {
            warn(p)
        } else {
            p
        });
    }
    // One page, for the furthest.
    if let Some(f) = changes.iter().filter_map(|o| o.far).max_by_key(|f| f.index) {
        let last = match f.last {
            Some(l) => format!("The last one used is {l}."),
            None => "None was used before.".to_string(),
        };
        pages.push(warn(text(
            "CHANGE GOES FAR",
            &format!("Address {}", f.index),
            &format!(
                "{last}\nA wallet restored from its seed\nwould not find this change by\nitself. If you did not expect\nthis, do not sign."
            ),
        )));
    }
    for o in &changes {
        pages.push(address(
            "CHANGE",
            &format!("{} BTC", btc(o.amount)),
            &o.address,
            &format!("yours: {}", o.ours.as_deref().unwrap_or("")),
            true,
        ));
    }
    let sending = r.sending();
    let pct = if sending > 0 {
        format!(
            "\n{:.2} % of the amount",
            r.fee as f64 * 100.0 / sending as f64
        )
    } else {
        String::new()
    };
    pages.push(Page {
        big: r.fee.to_string().into(),
        unit: "sat".into(),
        body: format!(
            "{:.1} sat/vB · {:.0} vB{pct}",
            r.fee as f64 / r.vsize.max(1.0),
            r.vsize
        )
        .into(),
        ..page(AMOUNT, "FEE")
    });
    let action = if sending > 0 {
        format!("Send {} BTC", btc(sending))
    } else {
        format!("Move {} BTC to yourself", btc(r.to_self()))
    };
    let mut body = format!(
        "fee {} sat · {}",
        r.fee,
        if r.rbf { "replaceable" } else { "final" }
    );
    if let Some(m) = &multi {
        body.push_str(&format!(
            "\nmultisig: signing {} of {}{}",
            m.after,
            m.need,
            if m.signing.len() >= 2 {
                format!(" ({} keys here)", m.signing.len())
            } else {
                String::new()
            }
        ));
    }
    pages.push(hold(&action, &body));
    pages
}

/// A multisig spend as the review shows it: the input furthest from
/// done decides.
struct MultiLine {
    need: usize,
    keys: usize,
    before: usize,
    after: usize,
    signing: Vec<bitcoin::bip32::Fingerprint>,
}

fn multisig_line(r: &gallium_core::device::Review) -> Option<MultiLine> {
    let worst = r
        .inputs
        .iter()
        .filter(|i| i.sigs.is_some())
        .min_by_key(|i| i.sigs.map(|(have, need)| have * 100 / need.max(1)))?;
    let (after, need) = worst.sigs?;
    let mut signing: Vec<_> = r
        .inputs
        .iter()
        .flat_map(|i| i.signing.iter().copied())
        .collect();
    signing.sort();
    signing.dedup();
    Some(MultiLine {
        need,
        keys: worst.keys,
        before: worst.before,
        after,
        signing,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
    use gallium_core::builder::{CoinChoice, Recipient, SendPolicy, SendRequest};
    use gallium_core::events::{ChainEvent, TxStatus};
    use gallium_core::types::Chain;
    use gallium_core::wallet::{DEFAULT_COMPARTMENT, Wallet};

    /// A device is asked for Legacy accounts as for the others.
    #[test]
    fn a_device_is_asked_for_every_type() {
        let wanted = first_accounts();
        for t in ScriptType::ALL {
            assert_eq!(wanted.iter().filter(|w| w.0 == t).count(), 5);
        }
        assert!(wanted.contains(&(ScriptType::P2pkh, 0)));
    }

    /// Keys from a file are never said to be read from the device.
    #[test]
    fn a_file_is_named_as_one() {
        let file = device_intro("Coldcard", "0f056943", "mainnet", 2, false, true);
        assert!(file.contains("from a file") && file.contains("by the app"));
        assert!(!file.contains("Signs on"));
        let device = device_intro("Coldcard", "0f056943", "mainnet", 2, false, false);
        assert!(device.contains("Signs on Coldcard") && !device.contains("file"));
        assert!(
            read_page(2, "Coldcard", "0f056943", FROM_FILE)
                .body
                .contains("its file")
        );
    }

    /// A multisig key from export files: the one asked for, or none.
    #[test]
    fn keys_from_export_files() {
        use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
        let net = bitcoin::Network::Bitcoin;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let file = |seed: u8, account: u32| {
            let m = Xpriv::new_master(net, &[seed; 32]).unwrap();
            let path = format!("m/48h/0h/{account}h/2h");
            let p: DerivationPath = path.parse().unwrap();
            let x = Xpub::from_priv(&secp, &m.derive_priv(&secp, &p).unwrap());
            let fp = m.fingerprint(&secp);
            format!(r#"{{"xfp":"{fp}","bip48_2":{{"deriv":"{path}","xpub":"{x}"}}}}"#)
        };
        let path = |p: &str| p.parse::<DerivationPath>().unwrap();
        let (first, second) = (file(7, 0), file(7, 1));
        let both = [first.clone(), second];
        for p in ["48'/0'/0'/2'", "48'/0'/1'/2'"] {
            assert_eq!(export_key(&both, &path(p), net).unwrap().path, path(p));
        }
        let none = |f: &[String], p: &str| export_key(f, &path(p), net).unwrap_err();
        assert!(none(&both, "48'/0'/2'/2'").contains("account number"));
        assert!(none(&both, "84'/0'/0'").contains("BIP48"));
        assert!(none(&[first, file(8, 0)], "48'/0'/0'/2'").contains("different wallets"));
        assert!(exporting("trezor").is_err() && exporting("coldcard").is_ok());
    }

    fn fund(w: &mut Wallet, spk: &ScriptBuf, sats: u64) -> OutPoint {
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([7; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: spk.clone(),
            }],
        };
        let txid = tx.compute_txid();
        w.apply(vec![
            ChainEvent::Tip {
                height: 900_010,
                time: 1_700_000_000,
            },
            ChainEvent::Tx {
                tx,
                parents: vec![],
                status: TxStatus::Confirmed {
                    height: 900_000,
                    time: 1_700_000_000,
                },
                seen: 1,
            },
        ]);
        OutPoint::new(txid, 0)
    }

    /// Titles of the review screens for a send of 30 000 sat to `to`.
    fn titles(to: impl Fn(&mut Wallet) -> bitcoin::Address, change_outputs: u32) -> Vec<String> {
        let (mut w, secrets) = Wallet::demo(Chain::Mainnet);
        let kc = w.keychains().iter().find(|k| k.is_account()).unwrap().id;
        let src = w.reveal(kc, false, DEFAULT_COMPARTMENT).unwrap();
        let spk = w.addr(src).spk.clone();
        let op = fund(&mut w, &spk, 100_000);
        let address = to(&mut w);
        let d = w
            .build(&SendRequest {
                compartment: DEFAULT_COMPARTMENT,
                coins: CoinChoice::Manual(vec![op]),
                recipients: vec![Recipient {
                    address,
                    amount: Some(Amount::from_sat(30_000)),
                }],
                fee_rate: 2.0,
                rbf: true,
                allow_mixing: false,
                policy: SendPolicy {
                    change_outputs,
                    ..Default::default()
                },
            })
            .unwrap();
        // Through base64, as it travels over the pipe.
        let psbt = Psbt::from_str(&d.psbt.to_string()).unwrap();
        let r = gallium_core::device::review(&psbt, &secrets, w.network()).unwrap();
        review_pages(&r)
            .iter()
            .map(|p| p.title.to_string())
            .collect()
    }

    #[test]
    fn far_change_is_said_before_the_change() {
        let own = |w: &mut Wallet| {
            let kc = w.keychains().iter().find(|k| k.is_account()).unwrap().id;
            let id = w.reveal(kc, true, DEFAULT_COMPARTMENT).unwrap();
            w.addr(id).address.clone()
        };
        let (mut w, _) = Wallet::demo(Chain::Mainnet);
        let address = own(&mut w).to_string();
        let mut r = gallium_core::device::Review {
            inputs: Vec::new(),
            outputs: vec![gallium_core::device::ReviewOutput {
                address,
                amount: 5_000,
                ours: Some("m/84'/0'/0'/1/50000".into()),
                change: true,
                stray: None,
                no_rules: false,
                far: None,
            }],
            fee: 100,
            vsize: 110.0,
            rbf: true,
        };
        let titles = |r: &gallium_core::device::Review| {
            let p = review_pages(r);
            p.iter().map(|p| p.title.to_string()).collect::<Vec<_>>()
        };
        assert!(!titles(&r).iter().any(|t| t == "CHANGE GOES FAR"));
        r.outputs[0].far = Some(gallium_core::persist::FarChange {
            index: 50_000,
            last: Some(15),
        });
        let t = titles(&r);
        let at = |s: &str| t.iter().position(|t| t == s).unwrap();
        assert_eq!(at("CHANGE GOES FAR") + 1, at("CHANGE"));
        let page = &review_pages(&r)[at("CHANGE GOES FAR")];
        assert!(page.tone == 2 && page.big.contains("50000") && page.body.contains(" 15."));
    }

    #[test]
    fn a_failed_write_is_an_error() {
        let path = std::path::Path::new("w.gallium");
        let message = |r| match r {
            Response::Error { message, .. } => message,
            _ => panic!("not an error"),
        };
        let ok = written(path, Response::Saved, || Ok(()));
        assert!(matches!(ok, Response::Saved));
        let full = || Err(std::io::Error::other("disk full").into());
        let m = message(written(path, Response::Saved, full));
        assert!(m.starts_with("writing w.gallium: ") && m.contains("disk full"));
        let m = message(written(path, Response::Saved, || panic!("in a write")));
        assert_eq!(m, "writing w.gallium: failed unexpectedly");
    }

    #[test]
    fn a_background_panic_is_an_error() {
        assert_eq!(caught(|| 7), Some(7));
        assert_eq!(caught(|| -> i32 { panic!("in a job") }), None);
        assert!(matches!(no_panic("Trezor", || Ok(7)), Ok(7)));
        let r = no_panic::<()>("Trezor", || panic!("in a driver"));
        assert_eq!(
            r.unwrap_err().to_string(),
            "Trezor: its driver failed unexpectedly"
        );
    }

    #[test]
    fn review_names_own_receive_addresses_not_change() {
        let own = |w: &mut Wallet| {
            let kc = w.keychains().iter().find(|k| k.is_account()).unwrap().id;
            let id = w.reveal(kc, false, DEFAULT_COMPARTMENT).unwrap();
            w.addr(id).address.clone()
        };
        let t = titles(own, 1);
        assert_eq!(
            t,
            [
                "REQUEST",
                "TO YOURSELF",
                "TO (YOURS)",
                "CHANGE",
                "FEE",
                "SIGN?"
            ],
            "{t:?}"
        );
        let other = |_: &mut Wallet| {
            bitcoin::Address::from_str("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
                .unwrap()
                .assume_checked()
        };
        let t = titles(other, 2);
        assert_eq!(
            t,
            ["REQUEST", "SEND", "TO", "CHANGE", "CHANGE", "FEE", "SIGN?"],
            "{t:?}"
        );
    }

    #[test]
    fn amounts() {
        assert_eq!(btc(12_000_000), "0.12 000 000");
        assert_eq!(btc(1), "0.00 000 001");
        assert_eq!(btc(2_100_000_000_000_000), "21000000.00 000 000");
    }
}

#[cfg(test)]
mod switch_tests {
    #[test]
    fn what_the_app_cannot_do_alone() {
        use super::switch_needs_yes;
        use crate::hw::{BLUETOOTH_WINDOW, SCREEN_READER};
        for (id, on, yes) in [
            ("trezor", true, true),
            ("trezor", false, false),
            ("camera", false, false),
            (BLUETOOTH_WINDOW, true, false),
            (BLUETOOTH_WINDOW, false, false),
            (SCREEN_READER, true, true),
            (SCREEN_READER, false, true),
        ] {
            assert_eq!(switch_needs_yes(id, on), yes, "{id} {on}");
        }
    }
}
