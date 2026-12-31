//! The controller: owns the open wallets and the shared demo chain, fills the
//! Slint properties and handles every callback.

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};
use std::str::FromStr;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use bitcoin::bip32::DerivationPath;
use bitcoin::hashes::Hash as _;
use bitcoin::{Address, Amount, OutPoint, Txid};
use gallium_chain::ChainSource;
use gallium_chain::demo::{DemoChain, DemoClient};
use gallium_chain::net::{Proxy, Target};
use gallium_core::builder::{CoinChoice, Draft, Recipient, SendPolicy, SendRequest};
use gallium_core::keys::KeychainId;
use gallium_core::message::verify_message;
use gallium_core::types::{Chain, CompartmentId, ScriptType};
use gallium_core::wallet::{AddrId, Flow, Owner, RESTORE_GAP, Wallet};
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel};

use crate::fmt::{self, Unit};
use crate::models::{AddrKind, AddrModel, CoinsModel, HistoryModel, Shared};
use gallium_core::checks::Check;

use crate::sending::Sending;
use crate::settings::{Server, Settings};
use crate::setupfiles::{self, SetupDrive};
use crate::signer::{Purpose, SignerLink};
use crate::txfiles;
use crate::{
    AboutDialog, AddrGroup, AddrLine, AddressTxDialog, AlertRow, AlertsDialog, AppMenus,
    BumpDialog, CardSlot, CertDialog, CertViewDialog, CertsDialog, ChartPoint, ChartTick, CheckRow,
    Choice, CompRow, CosignDialog, Field, FlowCard, ImportKeysDialog, KeychainInfo, MainWindow,
    MenuEntry, MessageDialog, MsKey, NewWalletDialog, ProtectionRow, RecvRow, ReviewDialog,
    ServerRow, SettingsDialog, ShortcutsDialog, SignStep, SigningTestDialog, SwitchRow,
    TestBackupDialog, TestRow, TxDialog, TxFileDialog, WalletFileRow, WalletInfoDialog, WalletTab,
    WalletUi, WalletWizard, WatchDialog, lookup, qr,
};
use gallium_core::persist::WalletData;
use gallium_pipe::{AccountSpec, Request, Response, SeedId, Switch, Via, WalletFile, WalletId};

const TAB_HISTORY: i32 = 0;
const TAB_SEND: i32 = 1;
const TAB_RECEIVE: i32 = 2;
const TAB_COINS: i32 = 4;

/// Chain backend tags for saved transaction caches: a cache is only used
/// with the backend it came from.
const BACKEND_DEMO: &str = "demo";
/// "-spv": caches from before confirmations were checked are dropped.
const BACKEND_ELECTRUM: &str = "electrum-spv";

fn backend_of(demo: bool) -> &'static str {
    if demo { BACKEND_DEMO } else { BACKEND_ELECTRUM }
}

/// Stands in for a server while none is configured (or the settings
/// cannot be used): the text says why.
struct NoServer(&'static str);

/// "Key file here" in the list of where an imported key is: after its two
/// first entries and the hardware wallets.
const KEY_FILE_PLACE: i32 = MS_DEVICES.len() as i32 + 2;

impl ChainSource for NoServer {
    fn description(&self) -> String {
        self.0.into()
    }
    fn watch(&mut self, _: &[bitcoin::ScriptBuf]) {}
    fn poll(&mut self) -> Vec<gallium_core::events::ChainEvent> {
        Vec::new()
    }
    fn broadcast(&mut self, _: &bitcoin::Transaction, _: usize) -> Result<Txid, String> {
        Err("no Electrum server configured (Settings)".into())
    }
    fn fee_estimates(&self) -> gallium_core::events::FeeEstimates {
        gallium_core::events::FeeEstimates {
            fast: 10.0,
            normal: 5.0,
            slow: 2.0,
        }
    }
    fn connected(&self) -> bool {
        false
    }
}
/// One key of a multisig in the wizard.
#[derive(Clone, Debug, Default)]
struct MsRow {
    /// 0 a new seed on the signer, 1 seed words there, 2 a pasted key,
    /// 3 a hardware wallet ([`MS_DEVICES`]`[device]`), 4 a key file
    /// ([`App::wizard_key_files`]`[file]`).
    source: i32,
    device: i32,
    /// A new or typed seed goes in a key file of its own.
    own_file: bool,
    /// It has a passphrase.
    passphrase: bool,
    file: i32,
    text: String,
    /// The seed the signer keeps for it.
    seed: Option<SeedId>,
    /// `[fingerprint/path]xpub`, once known.
    key: Option<String>,
    /// An imported key (descriptor, setup file): the seed or device chosen
    /// for it must give exactly this key.
    expected: Option<String>,
    /// An imported key not yet said to be on a device or elsewhere: the
    /// vault is not ready before.
    unplaced: bool,
    /// The device chosen for an imported key was not read: the signing
    /// test, or signing, will tell whether it is the right one.
    unread: bool,
    status: String,
    /// `status` says why the last try gave no key.
    failed: bool,
    busy: bool,
    /// The key of one of the open wallets: a seed on the signer (1), in a
    /// key file (4) or on a hardware wallet (3).
    wallet: Option<MsWallet>,
}

impl MsRow {
    /// An imported key's entry in the list of where it is
    /// ([`App::ms_place`] takes the same).
    fn place(&self) -> i32 {
        match self.source {
            _ if self.unplaced => -1,
            1 => 1,
            3 => 2 + self.device,
            4 => KEY_FILE_PLACE,
            _ => 0,
        }
    }

    /// The imported key `expected`, said to be on hardware wallet `device`
    /// ([`MS_DEVICES`]): taken at the user's word.
    fn on_device(expected: &str, device: i32) -> Self {
        MsRow {
            source: 3,
            device,
            key: Some(expected.to_string()),
            unread: true,
            status: "Assigned by you. You can check it now or later.".into(),
            ..Default::default()
        }
    }

    /// [`MsRow::on_device`], unless the device cannot sign with a key that
    /// deep: then the key stays elsewhere, and the row says why.
    fn said_on(expected: &str, device: i32) -> Self {
        use gallium_core::multisig::{device_signs_below, parse_key};
        let id = MS_DEVICES[device.clamp(0, MS_DEVICES.len() as i32 - 1) as usize];
        if parse_key(expected).is_ok_and(|k| !device_signs_below(id, &k.path)) {
            return MsRow {
                source: 2,
                text: expected.to_string(),
                key: Some(expected.to_string()),
                status: format!(
                    "{} cannot sign with a key this deep in its path",
                    gallium_core::types::device_name(id)
                ),
                ..Default::default()
            };
        }
        MsRow::on_device(expected, device)
    }

    /// An imported key that Tangem's cards cannot sign with: they are not
    /// offered for it.
    fn not_tangem(&self) -> bool {
        use gallium_core::multisig::{device_signs_below, parse_key};
        self.expected
            .as_deref()
            .and_then(|k| parse_key(k).ok())
            .is_some_and(|k| !device_signs_below("tangem", &k.path))
    }

    /// No export file to read the key from again: what an earlier read gave
    /// is not kept, as when a read on the signer fails.
    fn no_export(&mut self, e: String) {
        self.key = None;
        self.failed(e);
    }

    /// Reading the key failed or was cancelled. An imported key's device
    /// need not be read: it is as before.
    fn failed(&mut self, e: String) {
        self.busy = false;
        self.failed = true;
        if self.unread {
            self.key = self.expected.clone();
            self.status = format!(
                "Not checked: {}. You can check it now or later.",
                e.trim_end_matches('.')
            );
        } else {
            self.status = format!("{}.", capital(e.trim_end_matches('.')));
        }
    }
}

/// An open wallet as a multisig key.
#[derive(Clone, Debug)]
struct MsWallet {
    file: String,
    name: String,
    /// The master fingerprints of its accounts: a device must be one of
    /// them.
    fps: Vec<String>,
}

/// How `w` can give a multisig key: the row's source and device. None for
/// multisig, watch-only and private-key wallets and old Electrum seeds.
fn ms_wallet_kind(w: &Wallet) -> Option<(i32, i32)> {
    use gallium_core::keys::KeychainKind;
    if w.keychains().iter().any(|k| {
        matches!(
            k.kind,
            KeychainKind::Multisig(_) | KeychainKind::ElectrumOld { .. }
        )
    }) {
        return None;
    }
    if let Some(d) = w.hardware() {
        let i = MS_DEVICES.iter().position(|m| *m == d)?;
        return Some((3, i as i32));
    }
    if w.key_file().is_some() {
        return Some((4, 0));
    }
    w.has_seed().then_some((1, 0))
}

/// The hardware wallets in the order the wizard lists them, those never run
/// with a real one ([`gallium_core::types::untested`]) last: `Devices` in
/// wizards.slint and the device lists of its keys page (`MsKey.device`).
pub(crate) const MS_DEVICES: [&str; 10] = [
    "bitbox02",
    "trezor",
    "passport",
    "tangem",
    "ledger",
    "tapsigner",
    "keycard-shell",
    "keycard",
    "coldcard",
    "coldcard-q",
];

/// A SATSCARD as read for a sweep.
struct SatscardRead {
    card: String,
    chain: Chain,
    active: u32,
    slots: Vec<gallium_pipe::SatscardSlot>,
}

impl SatscardRead {
    /// The slots whose coins are looked up (full addresses only): sealed
    /// active, and unsealed.
    fn looked_up(&self) -> Vec<(usize, bitcoin::Address)> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.state != "unused")
            .filter_map(|(i, s)| {
                let a = bitcoin::Address::from_str(&s.address).ok()?;
                Some((i, a.require_network(self.chain.network()).ok()?))
            })
            .collect()
    }

    /// What the wizard says of the card, above its slots.
    fn status(&self) -> String {
        let mut s = format!(
            "SATSCARD {} · {} slots, slot {} next",
            self.card,
            self.slots.len(),
            self.active
        );
        if self.slots.iter().all(|s| s.state == "unused") {
            s.push_str("\nNo slot holds a key yet.");
        }
        let unused = self.slots.iter().filter(|s| s.state == "unused").count();
        if unused > 0 && unused < self.slots.len() {
            s.push_str(&format!(" · {unused} not used yet"));
        }
        s
    }

    /// The slots that hold or held a key, for the wizard's list, with the
    /// amounts found (if any).
    fn rows(&self, amounts: Option<&[u64]>, unit: Unit) -> Vec<CardSlot> {
        let looked = self.looked_up();
        let amount = |i: usize| -> String {
            match amounts.and_then(|a| {
                looked
                    .iter()
                    .position(|(j, _)| *j == i)
                    .and_then(|k| a.get(k))
            }) {
                Some(v) => format!("{} {}", fmt::plain(*v, unit), fmt::unit_name(unit)),
                None => String::new(),
            }
        };
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.state != "unused")
            .map(|(i, s)| CardSlot {
                name: format!("Slot {i}").into(),
                state: s.state.as_str().into(),
                address: fmt::shown(s.address.clone()).into(),
                whole: looked.iter().any(|(j, _)| *j == i),
                unsealed: s.state == "unsealed",
                amount: amount(i).into(),
            })
            .collect()
    }

    fn can_unseal(&self) -> bool {
        self.slots
            .get(self.active as usize)
            .is_some_and(|s| s.state == "sealed")
    }

    fn any_unsealed(&self) -> bool {
        self.slots.iter().any(|s| s.state == "unsealed")
    }
}

/// Shown when a wizard path that is not wired up yet is finished.
const PROTOTYPE: &str =
    "Not ready yet: this kind of wallet cannot be created so far, so nothing was created.";

/// Seconds between autosaves of a changed wallet.
const AUTOSAVE_SECS: u64 = 5;

/// How long a note from the signer stays in the status bar.
const NOTE_SECS: u64 = 10;

fn vm<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(v))
}

/// The wizard's device card (`Devices` in wizards.slint) as a device id,
/// for the devices that work so far.
fn wizard_device(card: i32) -> Option<&'static str> {
    MS_DEVICES
        .get(usize::try_from(card).ok()?.checked_sub(1)?)
        .copied()
}

/// A restore list as shown: a bullet a line.
fn restore_text(lines: &[String]) -> String {
    lines
        .iter()
        .map(|l| match l.strip_prefix(gallium_core::restore::UNDER) {
            Some(under) => format!("      – {under}"),
            None => format!("• {l}"),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Where multisig key `i` of the wizard comes back from.
fn ms_restore(i: usize, r: &MsRow) -> String {
    let fp = r
        .key
        .as_deref()
        .map(key_fingerprint)
        .map_or_else(|| (i + 1).to_string(), |f| format!("[{f}]"));
    let from = match r.source {
        0 | 1 if r.own_file => "its key file and password, or its seed words".into(),
        0 | 1 if r.passphrase => "its seed words and passphrase".into(),
        0 | 1 => "its seed words".into(),
        3 => format!(
            "your {}, or its backup",
            gallium_core::types::device_name(
                MS_DEVICES[r.device.clamp(0, MS_DEVICES.len() as i32 - 1) as usize]
            )
        ),
        4 => "its key file and password, or its seed words".into(),
        _ => "held elsewhere: whoever has it keeps its backup".into(),
    };
    format!("Key {fp}: {from}.")
}

fn field(k: &str, v: impl Into<String>) -> Field {
    Field {
        key: k.into(),
        value: v.into().into(),
    }
}

/// Runs `$body` with `$a: &mut App`, unless the app is gone or busy.
macro_rules! with_app {
    ($weak:expr, |$a:ident $(, $arg:ident : $t:ty)*| $body:expr) => {{
        let weak: Weak<RefCell<App>> = $weak.clone();
        move |$($arg: $t),*| {
            if let Some(rc) = weak.upgrade()
                && let Ok(mut guard) = rc.try_borrow_mut()
            {
                let $a: &mut App = &mut guard;
                $body;
            }
        }
    }};
}

/// Escape closes the window, as its title bar's button does.
macro_rules! escape_hides {
    ($d:expr) => {{
        let weak = $d.as_weak();
        $d.on_dismiss(move || {
            if let Some(d) = weak.upgrade() {
                let _ = d.hide();
            }
        });
    }};
}

mod certs;

/// Per-wallet state of the main window's forms, filters and selections:
/// saved when switching away from a wallet tab and restored on return.
struct UiState {
    tab: i32,
    history_filter: i32,
    history_search: SharedString,
    history_selected: i32,
    coins_filter: i32,
    coins_hide_frozen: bool,
    coins_move_to: i32,
    addr_kind: i32,
    addr_filter: i32,
    addr_show_unused: bool,
    addr_search: SharedString,
    addr_selected_id: i32,
    addr_label: SharedString,
    addr_sort_col: i32,
    addr_sort_asc: bool,
    recv_comp: i32,
    recv_type: i32,
    recv_label: SharedString,
    send_to: SharedString,
    send_desc: SharedString,
    send_amount: SharedString,
    send_max: bool,
    send_comp: i32,
    send_allow_mixing: bool,
    send_mix_confirm: SharedString,
    send_fee_rate: f32,
    send_rbf: bool,
    send_change_outputs: i32,
    send_error: SharedString,
    comp_selected: i32,
    comp_new_name: SharedString,
    comp_rename_text: SharedString,
}

impl Default for UiState {
    fn default() -> Self {
        UiState {
            tab: 0,
            history_filter: 0,
            history_search: SharedString::new(),
            history_selected: -1,
            coins_filter: 0,
            coins_hide_frozen: false,
            coins_move_to: 0,
            addr_kind: 0,
            addr_filter: 0,
            addr_show_unused: false,
            addr_search: SharedString::new(),
            addr_selected_id: -1,
            addr_label: SharedString::new(),
            addr_sort_col: -1,
            addr_sort_asc: true,
            recv_comp: 0,
            recv_type: 0,
            recv_label: SharedString::new(),
            send_to: SharedString::new(),
            send_desc: SharedString::new(),
            send_amount: SharedString::new(),
            send_max: false,
            send_comp: 0,
            send_allow_mixing: false,
            send_mix_confirm: SharedString::new(),
            send_fee_rate: 6.0,
            send_rbf: true,
            send_change_outputs: 1,
            send_error: SharedString::new(),
            comp_selected: -1,
            comp_new_name: SharedString::new(),
            comp_rename_text: SharedString::new(),
        }
    }
}

impl UiState {
    fn save(g: &WalletUi) -> Self {
        UiState {
            tab: g.get_tab(),
            history_filter: g.get_history_filter(),
            history_search: g.get_history_search(),
            history_selected: g.get_history_selected(),
            coins_filter: g.get_coins_filter(),
            coins_hide_frozen: g.get_coins_hide_frozen(),
            coins_move_to: g.get_coins_move_to(),
            addr_kind: g.get_addr_kind(),
            addr_filter: g.get_addr_filter(),
            addr_show_unused: g.get_addr_show_unused(),
            addr_search: g.get_addr_search(),
            addr_selected_id: g.get_addr_selected_id(),
            addr_label: g.get_addr_label(),
            addr_sort_col: g.get_addr_sort_col(),
            addr_sort_asc: g.get_addr_sort_asc(),
            recv_comp: g.get_recv_comp(),
            recv_type: g.get_recv_type(),
            recv_label: g.get_recv_label(),
            send_to: g.get_send_to(),
            send_desc: g.get_send_desc(),
            send_amount: g.get_send_amount(),
            send_max: g.get_send_max(),
            send_comp: g.get_send_comp(),
            send_allow_mixing: g.get_send_allow_mixing(),
            send_mix_confirm: g.get_send_mix_confirm(),
            send_fee_rate: g.get_send_fee_rate(),
            send_rbf: g.get_send_rbf(),
            send_change_outputs: g.get_send_change_outputs(),
            send_error: g.get_send_error(),
            comp_selected: g.get_comp_selected(),
            comp_new_name: g.get_comp_new_name(),
            comp_rename_text: g.get_comp_rename_text(),
        }
    }

    fn load(&self, g: &WalletUi) {
        g.set_recv_gap("".into());
        g.set_tab(self.tab);
        g.set_history_filter(self.history_filter);
        g.set_history_search(self.history_search.clone());
        g.set_history_selected(self.history_selected);
        g.set_coins_filter(self.coins_filter);
        g.set_coins_hide_frozen(self.coins_hide_frozen);
        g.set_coins_move_to(self.coins_move_to);
        g.set_addr_kind(self.addr_kind);
        g.set_addr_filter(self.addr_filter);
        g.set_addr_show_unused(self.addr_show_unused);
        g.set_addr_search(self.addr_search.clone());
        g.set_addr_selected_id(self.addr_selected_id);
        g.set_addr_label(self.addr_label.clone());
        g.set_addr_sort_col(self.addr_sort_col);
        g.set_addr_sort_asc(self.addr_sort_asc);
        g.set_recv_comp(self.recv_comp);
        g.set_recv_type(self.recv_type);
        g.set_recv_label(self.recv_label.clone());
        g.set_send_to(self.send_to.clone());
        g.set_send_desc(self.send_desc.clone());
        g.set_send_amount(self.send_amount.clone());
        g.set_send_max(self.send_max);
        g.set_send_comp(self.send_comp);
        g.set_send_allow_mixing(self.send_allow_mixing);
        g.set_send_mix_confirm(self.send_mix_confirm.clone());
        g.set_send_fee_rate(self.send_fee_rate);
        g.set_send_rbf(self.send_rbf);
        g.set_send_change_outputs(self.send_change_outputs);
        g.set_send_error(self.send_error.clone());
        g.set_comp_selected(self.comp_selected);
        g.set_comp_new_name(self.comp_new_name.clone());
        g.set_comp_rename_text(self.comp_rename_text.clone());
    }
}

struct Session {
    wallet: Shared<Wallet>,
    client: Box<dyn ChainSource>,
    /// Tag of the client's chain data (see `backend_of`).
    backend: &'static str,
    watched: usize,
    seen_version: u64,
    history: Rc<HistoryModel>,
    coins: Rc<CoinsModel>,
    addrs: Rc<AddrModel>,
    /// Coins chosen for the next send (empty: automatic selection).
    send_coins: Vec<OutPoint>,
    recv_current: Option<AddrId>,
    recv_kcs: Vec<KeychainId>,
    /// Form state while another wallet tab is active.
    ui: UiState,
    /// The wallet's file in the signer's wallets folder (empty: never
    /// saved, screenshots only), and its id in the current signer session
    /// (none: not open there, e.g. right after the signer restarted).
    file: String,
    wallet_id: Option<WalletId>,
    encrypted: bool,
    saved_version: u64,
    last_save: Instant,
    /// Finds what is new for a notification, and the version it last saw.
    news: gallium_core::news::Watcher,
    news_version: u64,
    /// Tells it from every other tab of this run, whatever their order.
    key: u64,
}

/// A new [`Session::key`].
fn session_key() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

impl Session {
    fn new(
        wallet: Wallet,
        client: Box<dyn ChainSource>,
        unit: Rc<Cell<Unit>>,
        file: String,
        wallet_id: Option<WalletId>,
        encrypted: bool,
    ) -> Self {
        let recv_kcs = wallet
            .keychains()
            .iter()
            .filter(|k| k.is_account())
            .map(|k| k.id)
            .collect();
        let backend = backend_of(wallet.demo);
        let news = gallium_core::news::Watcher::new(&wallet, gallium_chain::demo::now());
        let news_version = wallet.version();
        let wallet = Rc::new(RefCell::new(wallet));
        Session {
            backend,
            client,
            watched: 0,
            seen_version: 0,
            history: HistoryModel::new(wallet.clone(), unit.clone()),
            coins: CoinsModel::new(wallet.clone(), unit.clone()),
            addrs: AddrModel::new(wallet.clone(), unit),
            wallet,
            send_coins: Vec::new(),
            recv_current: None,
            recv_kcs,
            ui: UiState::default(),
            file,
            wallet_id,
            encrypted,
            saved_version: 0,
            last_save: Instant::now(),
            news,
            news_version,
            key: session_key(),
        }
    }

    /// The call that saves this wallet through the signer, if it is open
    /// there. The signer adds the keys' vault and writes the file.
    fn save_call(&mut self) -> Option<(Request, Purpose)> {
        let wallet = self.wallet_id?;
        let (data, version) = {
            let w = self.wallet.borrow();
            (w.snapshot(self.backend), w.version())
        };
        // Retry after an error later, not on every tick.
        self.last_save = Instant::now();
        Some((
            Request::SaveWallet {
                wallet,
                data: Box::new(data),
            },
            Purpose::Save {
                file: self.file.clone(),
                version,
            },
        ))
    }

    fn dirty(&self) -> bool {
        self.wallet.borrow().version() != self.saved_version
    }

    /// Keeps the subscription in step with the wallet and applies new events.
    fn sync(&mut self) {
        let n = self.wallet.borrow().addresses().len();
        if n != self.watched {
            let scripts = self.wallet.borrow().watched_scripts();
            self.client.watch(&scripts);
            self.watched = n;
        }
        let events = self.client.poll();
        if !events.is_empty() {
            self.wallet.borrow_mut().apply(events);
        }
    }

    /// What is new in the wallet since the last call.
    fn news(&mut self) -> Vec<gallium_core::news::News> {
        let w = self.wallet.borrow();
        if w.version() == self.news_version {
            return Vec::new();
        }
        self.news_version = w.version();
        self.news.news(&w)
    }
}

/// An open fee-bump dialog: which transaction, how, in which wallet.
struct Bump {
    dialog: BumpDialog,
    session: usize,
    txid: Txid,
    mode: BumpMode,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BumpMode {
    Rbf,
    Cancel,
    Cpfp,
}

struct Review {
    dialog: ReviewDialog,
    draft: Draft,
    session: usize,
    /// The PSBT with every signature so far (multisig, other devices).
    psbt: bitcoin::Psbt,
    /// Signed by the signer, not broadcast yet.
    signed: Option<bitcoin::Transaction>,
    sending: Sending,
    /// The multisig keys on hardware wallets still to sign (fingerprints,
    /// as the dialog's `devices`).
    devices: Vec<String>,
    /// The signer signed with this wallet's own seeds.
    here_done: bool,
    /// The signing call under way: `None` the wallet's seeds, else that
    /// key's device or key file.
    pending: Option<Option<String>>,
    /// The next step this computer can take (as `pending`).
    next: Option<Option<String>>,
    /// A loaded transaction no open wallet can sign: shown only.
    view_only: bool,
}

/// A multisig wallet's keys on hardware wallets and in key files, in key
/// order: (fingerprint, "Trezor [fingerprint]" or "key file [fingerprint]").
fn key_devices(w: &Wallet) -> Vec<(String, String)> {
    key_holders(w, false)
}

/// Like [`key_devices`], hardware wallets only (they have a screen).
fn hw_key_devices(w: &Wallet) -> Vec<(String, String)> {
    key_holders(w, true)
        .into_iter()
        .filter(|(fp, _)| {
            w.key_devices
                .get(fp)
                .is_some_and(|d| gallium_core::types::has_screen(d))
        })
        .collect()
}

fn key_holders(w: &Wallet, hardware_only: bool) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for p in w.keychains().iter().filter_map(|k| k.policy()) {
        for k in &p.keys {
            let fp = k.fingerprint.to_string();
            if let Some(d) = w.key_devices.get(&fp)
                && !out.iter().any(|(f, _)| *f == fp)
                && (!hardware_only || gallium_core::types::is_hardware(d))
            {
                let label = format!("{} [{fp}]", gallium_core::types::device_name(d));
                out.push((fp, label));
            }
        }
    }
    out
}

/// The wallet's key files, by seed fingerprint: its own (single-sig) and
/// its multisig keys in key files.
fn wallet_key_files(w: &Wallet) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if w.key_file().is_some()
        && let Some(a) = w.device_accounts().first()
    {
        out.push(a.fingerprint.to_string());
    }
    for (fp, _) in key_devices(w) {
        if w.key_devices
            .get(&fp)
            .is_some_and(|d| !gallium_core::types::is_hardware(d))
            && !out.contains(&fp)
        {
            out.push(fp);
        }
    }
    out
}

/// A sweep ready to be signed.
struct SweepPlan {
    sweep: gallium_core::sweep::Sweep,
    to: Address,
    rate: f64,
    session: usize,
    keychain: KeychainId,
    /// Unused receive addresses in a row before the one it goes to.
    unused: usize,
}

/// What a receive address after `unused` unused ones in a row means.
fn gap_warning(unused: usize) -> String {
    format!(
        "{unused} receive addresses in a row are unused before this one. Funds sent to it are safe and this wallet shows them. But a wallet restored from the seed, here or in other software, looks only {RESTORE_GAP} unused addresses ahead: the funds would still be there, but you may have to generate more addresses by hand until they show."
    )
}

/// Said when signatures that do not verify were left out, by input.
fn bad_signatures(inputs: &[usize]) -> String {
    if inputs.is_empty() {
        return String::new();
    }
    let n: Vec<String> = inputs.iter().map(|i| (i + 1).to_string()).collect();
    format!(
        "A signature for input {} is not valid and was left out: ask its signer to sign again. The others are kept.",
        n.join(", ")
    )
}

/// A key the signing test can ask for: where it is, and its fingerprint.
struct TestKey {
    name: String,
    /// Its id (`core::types::DEVICES`), or its key file's.
    device: String,
    fingerprint: String,
    key_file: bool,
}

/// Device `id` as the wizard's `Devices` and `VaultIcons.hw` count them,
/// from 1; 0 for none of them.
fn hw_number(id: &str) -> i32 {
    MS_DEVICES
        .iter()
        .position(|d| *d == id)
        .map_or(0, |i| i as i32 + 1)
}

/// The wallet's keys on hardware wallets, and a multisig's in key files.
fn device_keys(w: &Wallet) -> Vec<TestKey> {
    let key = |d: &str, fingerprint: String| {
        let key_file = !gallium_core::types::is_hardware(d);
        TestKey {
            name: if key_file {
                "Key file".to_string()
            } else {
                gallium_core::types::device_name(d).to_string()
            },
            device: d.to_string(),
            fingerprint,
            key_file,
        }
    };
    if let Some(d) = w.hardware() {
        let fp = w.device_accounts().first().map(|a| a.fingerprint);
        return fp.map(|f| key(d, f.to_string())).into_iter().collect();
    }
    w.key_devices
        .iter()
        .map(|(fp, d)| key(d, fp.clone()))
        .collect()
}

/// What was checked of each signing key, for Information; none for a wallet
/// without a key the signing test takes.
fn check_rows(w: &Wallet) -> Vec<CheckRow> {
    let tested = device_keys(w);
    let mut rows: Vec<CheckRow> = tested
        .iter()
        .map(|k| {
            let fp = k.fingerprint.parse().ok();
            let when = |c: fn(bitcoin::bip32::Fingerprint) -> Check| {
                fp.and_then(|f| w.checked(c(f))).map(fmt::full_day)
            };
            let (state, note) = match (when(Check::Signed), when(Check::Key)) {
                (Some(t), _) => (2, format!("Passed the signing test on {t}.")),
                (_, Some(t)) => (
                    1,
                    format!("Gave this vault's public key on {t}. No signing test yet."),
                ),
                _ => (0, "No signing test yet.".to_string()),
            };
            CheckRow {
                name: k.name.as_str().into(),
                key: k.fingerprint.as_str().into(),
                note: note.into(),
                state,
                key_file: k.key_file,
                hw: hw_number(&k.device),
            }
        })
        .collect();
    if rows.is_empty() {
        return rows;
    }
    for p in w.keychains().iter().filter_map(|k| k.policy()) {
        for k in &p.keys {
            let fp = k.fingerprint.to_string();
            if !tested.iter().any(|t| t.fingerprint == fp) {
                rows.push(CheckRow {
                    name: if w.has_seed() {
                        "Seed in the wallet file, or held elsewhere"
                    } else {
                        "Held elsewhere"
                    }
                    .into(),
                    key: fp.into(),
                    note: "Not tested from here.".into(),
                    state: 3,
                    ..Default::default()
                });
            }
        }
    }
    rows
}

/// `s` with a capital first letter.
fn capital(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

/// Said when only the first accounts could be looked up.
fn further_failed(e: &str) -> String {
    format!("The next accounts could not be looked up: {e}. There may be more accounts than these.")
}

/// The review dialog's button for a key holder's label.
fn sign_button(label: &str) -> String {
    if label.starts_with("key file") {
        format!("Sign with {label}")
    } else {
        format!("Sign on {label}")
    }
}

/// What to say of a setup file saved or not.
fn saved_setup(r: std::io::Result<std::path::PathBuf>) -> (String, bool) {
    match r {
        Ok(p) => (format!("Saved {}: public keys only.", p.display()), true),
        Err(e) => (format!("Not saved: {e}"), false),
    }
}

/// The fingerprint of a `[fingerprint/path]xpub` key.
fn key_fingerprint(key: &str) -> String {
    key.trim_start_matches('[')
        .split(['/', ']'])
        .next()
        .unwrap_or_default()
        .to_string()
}

/// The same key (origin and xpub), however written.
fn same_key(a: &str, b: &str) -> bool {
    match (
        gallium_core::multisig::parse_key(a),
        gallium_core::multisig::parse_key(b),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Whether key `fp` still has an input of `psbt` to sign.
fn unsigned_by(psbt: &bitcoin::Psbt, fp: &str) -> bool {
    psbt.inputs.iter().any(|i| {
        i.final_script_witness.is_none()
            && i.bip32_derivation.iter().any(|(pk, (f, _))| {
                f.to_string() == fp && !i.partial_sigs.contains_key(&bitcoin::PublicKey::new(*pk))
            })
    })
}

pub struct App {
    me: Weak<RefCell<App>>,
    ui: MainWindow,
    chain: Rc<RefCell<DemoChain>>,
    sessions: Vec<Session>,
    active: usize,
    unit: Rc<Cell<Unit>>,
    clipboard: Option<arboard::Clipboard>,
    review: Option<Review>,
    cosign: Option<CosignDialog>,
    /// The review's PSBT as a file, and the drives its list shows.
    tx_file: Option<TxFileDialog>,
    tx_drives: Vec<std::path::PathBuf>,
    /// A loaded signed transaction that is not this wallet's.
    cosign_tx: Option<(bitcoin::Transaction, Sending)>,
    /// The transaction files offered in "Load transaction".
    cosign_files: Vec<std::path::PathBuf>,
    bump: Option<Bump>,
    tx_dialogs: Vec<TxDialog>,
    /// Transactions of one address (double-click in Addresses).
    addr_txs: Option<AddressTxDialog>,
    message: Option<MessageDialog>,
    /// Counts the message windows closed: an answer for one of them is not
    /// shown in the next.
    message_no: u64,
    info: Option<WalletInfoDialog>,
    /// The signing test window and its wallet's file.
    signing_test: Option<(String, SigningTestDialog)>,
    /// The Test backup window: the wallet's file, the window.
    test_backup: Option<(String, TestBackupDialog)>,
    backup_drives: Vec<SetupDrive>,
    backup_rx: Option<Receiver<Vec<SetupDrive>>>,
    /// The drives the Information window offers for the setup file.
    info_drives: Vec<std::path::PathBuf>,
    /// The same, as the wizard lists them.
    setup_drives: Vec<std::path::PathBuf>,
    import: Option<ImportKeysDialog>,
    watch: Option<WatchDialog>,
    wizard: Option<WalletWizard>,
    /// The wizard's seed, kept on the signer, and its network.
    wiz_seed: Option<(SeedId, Chain)>,
    /// That seed is an Electrum seed: its wallet has its one account.
    wiz_electrum: bool,
    /// The key files the signer found (all networks).
    key_files: Vec<gallium_pipe::KeyFileInfo>,
    /// A typed seed's accounts, as looked up on the server.
    found: Vec<lookup::Found>,
    /// Which entry of `found` each row of the wizard's list is.
    found_rows: Vec<usize>,
    lookup_rx: Option<Receiver<Result<Vec<lookup::Result1>, String>>>,
    /// The path last typed for an existing seed, whose type was set.
    other_path: String,
    /// A path with something against it that was said (Information window):
    /// asked again, it is added.
    info_asked: Option<(String, i32)>,
    /// How the wizard's Trezor was connected, for reading it again.
    wiz_via: Option<Via>,
    /// The accounts are from a device's export files: there are no more.
    wiz_files: bool,
    /// The multisig keys in the wizard.
    ms: Vec<MsRow>,
    /// The drives found for the wizard's import from a file.
    ms_drives: Vec<SetupDrive>,
    /// They are being looked at (a drive can be slow, and macOS may ask
    /// the user first).
    ms_look_rx: Option<Receiver<Vec<SetupDrive>>>,
    /// The multisig's threshold follows the number of keys (a majority)
    /// until it is set by hand.
    ms_threshold_auto: bool,
    /// A brain wallet's coins being looked up, and the ones found.
    sweep_rx: Option<Receiver<Result<Vec<gallium_core::sweep::SweepCoin>, String>>>,
    /// A SATSCARD read in the wizard: its ident, network and slots, and
    /// the lookup of their coins.
    satscard: Option<SatscardRead>,
    satscard_rx: Option<Receiver<Result<Vec<u64>, String>>>,
    sweep_coins: Vec<gallium_core::sweep::SweepCoin>,
    /// A sweep signed on the signer: its draft, destination session and
    /// keychain.
    sweep: Option<(bitcoin::Psbt, usize, KeychainId)>,
    /// A signed sweep that could not be sent yet, its session and
    /// keychain.
    sweep_tx: Option<(bitcoin::Transaction, usize, KeychainId, Sending)>,
    about: Option<AboutDialog>,
    shortcuts: Option<ShortcutsDialog>,
    settings: Settings,
    settings_dialog: Option<SettingsDialog>,
    /// The ids of the switches shown in Settings, in their order.
    switch_ids: Vec<String>,
    /// Decisions on server certificates, shared by every connection.
    certs: std::sync::Arc<gallium_chain::certs::CertStore>,
    /// The certificate being asked about, and its dialog.
    cert_dialog: Option<(CertDialog, gallium_chain::certs::CertInfo)>,
    certs_dialog: Option<CertsDialog>,
    cert_view: Option<CertViewDialog>,
    /// Certificates decided on this session (shown in the list).
    cert_seen: Vec<gallium_chain::certs::CertInfo>,
    alerts_dialog: Option<AlertsDialog>,
    /// The session of each row in the alerts window.
    alert_sessions: Vec<usize>,
    /// Alerts in all sessions when the window was last filled.
    alerts_seen: usize,
    /// A `bitcoin:` link just applied to the Send form: (address, note).
    uri_note: RefCell<Option<(String, String)>>,
    new_dialog: Option<NewWalletDialog>,
    /// The Open dialog and the files it lists.
    /// The separate signer process.
    signer: SignerLink,
    /// Wallets from the last session still to open, last first.
    /// The wallet files on the start screen, by row.
    start_files: Vec<String>,
    /// A short message for the status bar.
    note: Option<(String, Instant)>,
    notifier: crate::notify::Notifier,
    /// Started with `--demo` (no server lookups).
    demo_mode: bool,
    /// Wallets being opened again in a new signer session, and the calls
    /// about them that wait for it.
    reattaching: std::collections::HashSet<String>,
    deferred: Vec<Deferred>,
}

/// A call about a wallet that is not open in the signer yet: sent once it
/// is (after the signer restarted).
struct Deferred {
    file: String,
    req: Box<dyn FnOnce(WalletId) -> Request>,
    purpose: Purpose,
}

/// Coming to the front after a click on a notification (macOS does it by
/// itself). On Windows and X11 a window asks for it. On Wayland one window
/// can, with the click's token: the one the click opens, else the main
/// window; without a token Gallium stays where it is.
#[cfg(not(target_os = "macos"))]
mod front {
    use slint::winit_030::WinitWindowAccessor;

    pub fn raise(main: &slint::Window) {
        main.with_winit_window(|w| w.focus_window());
    }

    #[cfg(target_os = "linux")]
    pub mod token {
        use std::cell::RefCell;

        use slint::winit_030::WinitWindowAccessor;
        use slint::winit_030::winit::platform::startup_notify::WindowAttributesExtStartupNotify;
        use slint::winit_030::winit::window::ActivationToken;

        thread_local! {
            /// For the next window made.
            static TOKEN: RefCell<Option<String>> = const { RefCell::new(None) };
        }

        /// Before the first window.
        pub fn set_up() -> Result<(), slint::PlatformError> {
            slint::BackendSelector::new()
                .with_winit_window_attributes_hook(|a| match TOKEN.take() {
                    Some(t) => a.with_activation_token(ActivationToken::from_raw(t)),
                    None => a,
                })
                .select()?;
            // The name of the .desktop file: whose icon the windows have.
            slint::set_xdg_app_id("org.gallium.wallet")
        }

        /// No window opened with it: the main window takes it, so that it
        /// comes to the front and the desktop stops waiting.
        pub fn use_left(main: &slint::Window) {
            if let Some(t) = TOKEN.take() {
                main.with_winit_window(|w| gallium_wayland::activate(w, &t));
            }
        }

        /// For the signer's window, if the user is in one of ours.
        pub fn for_signer(main: &slint::Window) -> Option<String> {
            main.with_winit_window(gallium_wayland::token)
                .flatten()
                .filter(|t| gallium_pipe::token_ok(t))
        }

        pub fn set(token: Option<String>) {
            TOKEN.set(token);
        }
    }
}

thread_local! {
    /// The main window, while the app runs.
    static MAIN: RefCell<slint::Weak<MainWindow>> = RefCell::default();
}

/// Gallium was opened again: the main window comes to the front, on Linux
/// with the desktop's token. From any thread. (On macOS and Windows the
/// launcher brings it there itself.)
pub fn opened_again(token: Option<String>) {
    let _ = slint::invoke_from_event_loop(move || {
        let Some(ui) = MAIN.with_borrow(|w| w.upgrade()) else {
            return;
        };
        ui.window().set_minimized(false);
        #[cfg(target_os = "linux")]
        if let Some(t) = token.filter(|t| gallium_pipe::token_ok(t)) {
            front::token::set(Some(t));
            front::token::use_left(ui.window());
        }
        #[cfg(not(target_os = "linux"))]
        let _ = token;
        #[cfg(not(target_os = "macos"))]
        front::raise(ui.window());
    });
}

pub fn run(demo: bool) -> Result<(), slint::PlatformError> {
    #[cfg(target_os = "linux")]
    front::token::set_up()?;
    let (app, ui, _timer) = start(demo, false)?;
    MAIN.set(ui.as_weak());
    let weak = Rc::downgrade(&app);
    ui.window().on_close_requested(move || {
        if let Some(a) = weak.upgrade() {
            let mut a = a.borrow_mut();
            a.save_all();
            a.signer.stop();
        }
        let _ = slint::quit_event_loop();
        slint::CloseRequestResponse::HideWindow
    });
    slint::run_event_loop()?;
    Ok(())
}

/// Creates the main window and controller and shows the window.
/// `shot`: headless screenshots; starts with one fresh wallet, no dialogs.
/// The settings window's note on a server's certificates: "trusted",
/// "rejected", both, or "" when nothing is decided.
fn cert_note(certs: &[crate::settings::KnownCert], srv: &Server) -> String {
    let server = format!("{}:{}", srv.host, srv.port);
    let mine = || certs.iter().filter(|c| c.server == server);
    match (mine().any(|c| c.trusted), mine().any(|c| !c.trusted)) {
        (true, true) => "trusted, rejected".into(),
        (true, false) => "trusted".into(),
        (false, true) => "rejected".into(),
        (false, false) => String::new(),
    }
}

pub fn start(
    demo: bool,
    shot: bool,
) -> Result<(Rc<RefCell<App>>, MainWindow, Timer), slint::PlatformError> {
    #[cfg(target_os = "macos")]
    disable_window_tabbing();
    let ui = MainWindow::new()?;
    let settings = Settings::load();
    let app = Rc::new_cyclic(|me| {
        RefCell::new(App {
            me: me.clone(),
            ui: ui.clone_strong(),
            chain: Rc::new(RefCell::new(DemoChain::new())),
            sessions: Vec::new(),
            active: 0,
            unit: Rc::new(Cell::new(if settings.unit_sat {
                Unit::Sat
            } else {
                Unit::Btc
            })),
            clipboard: arboard::Clipboard::new().ok(),
            review: None,
            cosign: None,
            cosign_tx: None,
            cosign_files: Vec::new(),
            bump: None,
            tx_dialogs: Vec::new(),
            addr_txs: None,
            message: None,
            message_no: 0,
            info: None,
            signing_test: None,
            test_backup: None,
            backup_drives: Vec::new(),
            backup_rx: None,
            info_drives: Vec::new(),
            setup_drives: Vec::new(),
            tx_file: None,
            tx_drives: Vec::new(),
            import: None,
            watch: None,
            wizard: None,
            wiz_seed: None,
            wiz_electrum: false,
            key_files: Vec::new(),
            found: Vec::new(),
            found_rows: Vec::new(),
            lookup_rx: None,
            other_path: String::new(),
            info_asked: None,
            wiz_via: None,
            wiz_files: false,
            ms: Vec::new(),
            ms_drives: Vec::new(),
            ms_look_rx: None,
            ms_threshold_auto: true,
            sweep_rx: None,
            sweep_coins: Vec::new(),
            sweep: None,
            sweep_tx: None,
            satscard: None,
            satscard_rx: None,
            about: None,
            shortcuts: None,
            certs: certs::store(&settings),
            cert_dialog: None,
            certs_dialog: None,
            cert_view: None,
            cert_seen: Vec::new(),
            settings: settings.clone(),
            settings_dialog: None,
            switch_ids: Vec::new(),
            alerts_dialog: None,
            alert_sessions: Vec::new(),
            alerts_seen: 0,
            uri_note: RefCell::new(None),
            new_dialog: None,
            signer: SignerLink::new(),
            start_files: Vec::new(),
            note: None,
            notifier: crate::notify::Notifier::new(),
            demo_mode: demo && !shot,
            reattaching: Default::default(),
            deferred: Vec::new(),
        })
    });
    let weak = Rc::downgrade(&app);
    wire(&ui, &weak);
    ui.set_demo_mode(demo);
    app.borrow().refresh_menus();
    {
        let mut a = app.borrow_mut();
        if shot {
            a.signer.disable();
            a.create_wallet("Demo wallet 1".into());
        } else {
            a.signer.start();
            // Nothing is opened by itself: the start screen lists the
            // wallet files (the signer only reads their headers).
            a.list_wallets();
        }
    }
    app.borrow_mut().refresh();

    let timer = Timer::default();
    timer.start(
        TimerMode::Repeated,
        Duration::from_millis(150),
        with_app!(weak, |a| a.tick()),
    );
    ui.show()?;
    Ok((app, ui, timer))
}

/// macOS adds "Show Tab Bar" to the View menu (native window tabs) unless
/// automatic window tabbing is turned off. Wallets have their own tabs.
#[cfg(target_os = "macos")]
fn disable_window_tabbing() {
    if let Some(mtm) = objc2::MainThreadMarker::new() {
        objc2_app_kit::NSWindow::setAllowsAutomaticWindowTabbing(false, mtm);
    }
}

fn wire(ui: &MainWindow, weak: &Weak<RefCell<App>>) {
    ui.on_menu(with_app!(weak, |a, id: SharedString| a.menu(id.as_str())));
    ui.on_open_file(with_app!(weak, |a| a.open_start_file()));
    ui.on_rename_file(with_app!(weak, |a, name: SharedString| a
        .edit_start_file(Some(name.trim()))));
    ui.on_delete_file(with_app!(weak, |a| a.edit_start_file(None)));
    ui.on_select_wallet(with_app!(weak, |a, i: i32| {
        a.leave_start_tab(false);
        a.switch_to(i as usize)
    }));
    ui.on_select_start(with_app!(weak, |a| a.open_start_tab()));
    ui.on_close_start(with_app!(weak, |a| a.leave_start_tab(true)));
    ui.on_close_wallet(with_app!(weak, |a, i: i32| a.close_session(i as usize)));

    let g = ui.global::<WalletUi>();
    g.on_copy(with_app!(weak, |a, text: SharedString| a.copy(text.as_str())));

    // History.
    g.on_history_filter_changed(with_app!(weak, |a| a.refresh_history()));
    g.on_open_tx(with_app!(weak, |a, txid: SharedString| a.open_tx(txid.as_str())));
    g.on_tx_bump(with_app!(
        weak,
        |a, txid: SharedString, mode: SharedString| {
            let i = a.active;
            a.open_bump(i, txid.as_str(), mode.as_str());
        }
    ));

    // Coins.
    g.on_coins_filter_changed(with_app!(weak, |a| a.refresh_coins()));
    g.on_coin_pick(with_app!(weak, |a, index: i32, mods: i32| {
        if let Some(s) = a.sessions.get(a.active) {
            s.coins.pick(index.max(0) as usize, mods);
            a.refresh_coin_selection();
        }
    }));
    g.on_coins_select_all(with_app!(weak, |a| {
        if let Some(s) = a.sessions.get(a.active) {
            s.coins.set_selection(s.coins.shown());
            a.refresh_coin_selection();
        }
    }));
    g.on_coins_clear(with_app!(weak, |a| {
        if let Some(s) = a.sessions.get(a.active) {
            s.coins.set_selection([]);
            a.refresh_coin_selection();
        }
    }));
    g.on_coins_freeze(with_app!(weak, |a, frozen: bool| a.coins_freeze(frozen)));
    g.on_coins_move(with_app!(weak, |a| a.coins_move()));
    g.on_coins_spend(with_app!(weak, |a| a.coins_spend()));
    g.on_coin_action(with_app!(
        weak,
        |a, key: SharedString, action: SharedString| {
            a.coin_action(key.as_str(), action.as_str())
        }
    ));
    g.on_coin_move(with_app!(weak, |a, key: SharedString, ci: i32| {
        if let (Some(s), Ok(op)) = (a.sessions.get(a.active), OutPoint::from_str(key.as_str())) {
            let mut w = s.wallet.borrow_mut();
            if let Some(c) = w.compartments().get(ci as usize).map(|c| c.id) {
                w.set_utxo_compartment(op, c);
            }
        }
    }));

    // Addresses.
    g.on_addr_filter_changed(with_app!(weak, |a| a.refresh_addresses()));
    g.on_addr_more(with_app!(weak, |a| a.more_addresses()));
    g.on_addr_sort(with_app!(weak, |a, col: i32| {
        let g = a.ui.global::<WalletUi>();
        let (cur, asc) = (g.get_addr_sort_col(), g.get_addr_sort_asc());
        // Same column: flip; new column: numbers start largest first.
        let asc = if cur == col {
            !asc
        } else {
            !matches!(col, 5 | 6)
        };
        g.set_addr_sort_col(col);
        g.set_addr_sort_asc(asc);
        a.refresh_addresses();
    }));
    g.on_addr_pick(with_app!(weak, |a, index: i32, mods: i32| {
        let Some(s) = a.sessions.get(a.active) else {
            return;
        };
        let keep_focus =
            mods & crate::models::PICK_CONTEXT != 0 && s.addrs.selected.borrow().len() > 1;
        if let Some(id) = s.addrs.pick(index.max(0) as usize, mods)
            && !keep_focus
        {
            a.ui.global::<WalletUi>().set_addr_selected_id(id as i32);
        }
        a.refresh_addr_selection(true);
    }));
    g.on_addr_save_label(with_app!(weak, |a| {
        let g = a.ui.global::<WalletUi>();
        let id = g.get_addr_selected_id();
        if let (Some(s), true) = (a.sessions.get(a.active), id >= 0) {
            s.wallet
                .borrow_mut()
                .set_address_label(id as usize, g.get_addr_label().trim());
        }
    }));
    g.on_addr_action(with_app!(weak, |a, id: i32, action: SharedString| a
        .addr_action(id as usize, action.as_str())));
    g.on_addr_move(with_app!(weak, |a, id: i32, ci: i32| {
        if let Some(s) = a.sessions.get(a.active) {
            let mut w = s.wallet.borrow_mut();
            if let Some(c) = w.compartments().get(ci as usize).map(|c| c.id) {
                w.set_address_compartment(id as usize, c);
            }
        }
    }));

    // Receive.
    g.on_recv_changed(with_app!(weak, |a| {
        a.ui.global::<WalletUi>().set_recv_gap("".into());
        if let Some(s) = a.sessions.get_mut(a.active) {
            s.recv_current = None;
        }
        a.refresh_receive();
    }));
    g.on_recv_new(with_app!(weak, |a| a.recv_new(false)));
    g.on_recv_new_anyway(with_app!(weak, |a| a.recv_new(true)));
    g.on_recv_pick(with_app!(weak, |a, id: i32| {
        if let Some(s) = a.sessions.get_mut(a.active) {
            s.recv_current = Some(id as usize);
            let label = s.wallet.borrow().addr(id as usize).label.clone();
            a.ui.global::<WalletUi>().set_recv_label(label.into());
        }
        a.refresh_receive();
    }));
    g.on_recv_save_label(with_app!(weak, |a| {
        if let Some(s) = a.sessions.get(a.active)
            && let Some(id) = s.recv_current
        {
            let label = a.ui.global::<WalletUi>().get_recv_label();
            s.wallet.borrow_mut().set_address_label(id, label.trim());
        }
    }));
    g.on_recv_sign(with_app!(weak, |a| {
        if let Some(id) = a.sessions.get(a.active).and_then(|s| s.recv_current) {
            a.addr_action(id, "sign");
        }
    }));
    g.on_recv_show(with_app!(weak, |a| {
        if let Some(id) = a.sessions.get(a.active).and_then(|s| s.recv_current) {
            a.addr_action(id, "show");
        }
    }));

    // Send.
    g.on_send_changed(with_app!(weak, |a| a.refresh_send()));
    g.on_send_clear(with_app!(weak, |a| a.send_clear()));
    g.on_send_clear_coins(with_app!(weak, |a| {
        if let Some(s) = a.sessions.get_mut(a.active) {
            s.send_coins.clear();
        }
        a.refresh_send();
    }));
    g.on_send_pay(with_app!(weak, |a| a.send_pay()));

    // Compartments.
    g.on_comp_add(with_app!(weak, |a| {
        let g = a.ui.global::<WalletUi>();
        let name = g.get_comp_new_name().trim().to_string();
        if let (Some(s), false) = (a.sessions.get(a.active), name.is_empty()) {
            s.wallet.borrow_mut().add_compartment(&name);
            g.set_comp_new_name("".into());
        }
    }));
    g.on_comp_rename(with_app!(weak, |a| {
        let g = a.ui.global::<WalletUi>();
        let name = g.get_comp_rename_text().trim().to_string();
        if let Some(s) = a.sessions.get(a.active) {
            let mut w = s.wallet.borrow_mut();
            let id = w
                .compartments()
                .get(g.get_comp_selected() as usize)
                .map(|c| c.id);
            if let (Some(id), false) = (id, name.is_empty()) {
                w.rename_compartment(id, &name);
            }
        }
    }));
    g.on_comp_color(with_app!(weak, |a, c: slint::Color| {
        a.set_comp_color([c.red(), c.green(), c.blue()]);
    }));
    g.on_comp_color_hex(with_app!(weak, |a, hex: SharedString| {
        let h = hex.trim().trim_start_matches('#');
        let rgb = (h.len() == 6)
            .then(|| u32::from_str_radix(h, 16).ok())
            .flatten()
            .map(|v| [(v >> 16) as u8, (v >> 8) as u8, v as u8]);
        match rgb {
            Some(rgb) => a.set_comp_color(rgb),
            None => a.set_note("A colour is six hex digits, e.g. #4ca3dd."),
        }
    }));
    g.on_comp_action(with_app!(weak, |a, id: i32, action: SharedString| a
        .comp_action(id as CompartmentId, action.as_str())));
}

impl App {
    fn session(&self) -> Option<&Session> {
        self.sessions.get(self.active)
    }

    /// The menus (menu bar and ☰ alike): one list each, made here from
    /// what is open now.
    fn refresh_menus(&self) {
        let open = self.session().is_some();
        let item = |title: &str, action: &str, enabled: bool| MenuEntry {
            title: title.into(),
            action: action.into(),
            enabled,
        };
        let mut files = vec![
            item("New wallet…", "new-wallet", true),
            item("Import wallet…", "import-wallet", true),
            item("Open wallet…", "open", true),
        ];
        if self.ui.get_demo_mode() {
            files.push(item("New demo wallet…", "new-demo", true));
        }
        files.push(item("Close wallet", "close", open));
        let mut wallet = vec![
            item("Information…", "info", open),
            item("Password…", "password", open),
        ];
        if let Some(s) = self.session() {
            let w = s.wallet.borrow();
            if !device_keys(&w).is_empty() {
                wallet.push(item("Signing test…", "signing-test", true));
            }
            if w.keychains().iter().any(|k| k.policy().is_some()) {
                wallet.push(item("Test backup…", "test-backup", true));
            }
            for (i, fp) in wallet_key_files(&w).iter().enumerate() {
                wallet.push(item(
                    &format!("Password of key file [{fp}]…"),
                    &format!("keyfile-password:{i}"),
                    true,
                ));
            }
            if w.is_key_wallet() {
                wallet.push(item("Import private keys…", "import", true));
            }
        }
        wallet.push(item("Sweep…", "sweep", open));
        wallet.push(item("Watch xpubs or addresses…", "watch", open));
        let view = vec![
            item("Amounts in BTC", "unit-btc", true),
            item("Amounts in sat", "unit-sat", true),
            item("Signer", "signer", true),
        ];
        let tools = vec![
            item("Load transaction (PSBT or hex)…", "cosign", open),
            item("Sign / verify message…", "message", true),
            item("Security alerts…", "alerts", true),
            item("Server certificates…", "certs", true),
        ];
        // Set only what changed: this runs on every address refresh, and a
        // new model would rebuild a menu the user may have open.
        let same = |m: ModelRc<MenuEntry>, v: &[MenuEntry]| m.iter().eq(v.iter().cloned());
        let g = self.ui.global::<AppMenus>();
        if !same(g.get_files(), &files) {
            g.set_files(vm(files));
        }
        if !same(g.get_wallet(), &wallet) {
            g.set_wallet(vm(wallet));
        }
        if !same(g.get_view(), &view) {
            g.set_view(vm(view));
        }
        if !same(g.get_tools(), &tools) {
            g.set_tools(vm(tools));
        }
    }

    fn copy(&mut self, text: &str) {
        if let Some(c) = &mut self.clipboard {
            let _ = c.set_text(text.to_string());
        }
    }

    fn menu(&mut self, id: &str) {
        match id {
            "new-demo" if self.demo_mode => self.open_new_dialog(),
            "open" => self.open_start_tab(),
            "password" => {
                self.wallet_call(
                    self.active,
                    move |wallet| Request::ChangePassword { wallet },
                    |file| Purpose::Password { file },
                );
                self.set_note("Set the password on the signer.");
            }
            k if k.starts_with("keyfile-password:") => {
                let fp = self.session().and_then(|s| {
                    let i: usize = k["keyfile-password:".len()..].parse().ok()?;
                    wallet_key_files(&s.wallet.borrow()).get(i).cloned()
                });
                if let Some(key) = fp {
                    self.wallet_call(
                        self.active,
                        move |wallet| Request::KeyFilePassword { wallet, key },
                        |_| Purpose::KeyFilePassword,
                    );
                    self.set_note("Set the key file's password on the signer.");
                }
            }
            "cosign" => self.open_cosign(),
            "close" => self.close_session(self.active),
            "quit" => {
                self.save_all();
                self.signer.stop();
                let _ = slint::quit_event_loop();
            }
            "info" => self.open_info(),
            "signing-test" => self.open_signing_test(false),
            "test-backup" => self.open_test_backup(),
            "import" => {
                if self
                    .session()
                    .is_some_and(|s| s.wallet.borrow().is_key_wallet())
                {
                    self.open_import()
                }
            }
            "sweep" => self.open_sweep(),
            "new-watch" => self.open_watch(true),
            "new-wallet" => self.open_wizard(false),
            "import-wallet" => self.open_wizard(true),
            "watch" => {
                if self.session().is_some() {
                    self.open_watch(false)
                }
            }
            "message" => self.open_message(None),
            "signer" => {
                self.signer.show();
                self.refresh_status();
            }
            "settings" => self.open_settings(),
            "alerts" => self.open_alerts(),
            "certs" => self.open_certs(),
            "shortcuts" => {
                let d = self.shortcuts.get_or_insert_with(|| {
                    let d = ShortcutsDialog::new().expect("dialog");
                    escape_hides!(d);
                    d
                });
                let _ = d.show();
            }
            "about" => self.open_about(),
            "unit-btc" => {
                self.unit.set(Unit::Btc);
                self.refresh();
            }
            "unit-sat" => {
                self.unit.set(Unit::Sat);
                self.refresh();
            }
            _ => {}
        }
    }

    /// Makes wallet `i` the active tab, keeping each wallet's form state.
    fn switch_to(&mut self, i: usize) {
        if i >= self.sessions.len() || i == self.active {
            return;
        }
        let g = self.ui.global::<WalletUi>();
        if let Some(s) = self.sessions.get_mut(self.active) {
            s.ui = UiState::save(&g);
        }
        self.active = i;
        self.sessions[i].ui.load(&g);
        self.refresh();
    }

    /// Form state for a new wallet tab, from the settings.
    fn fresh_ui_state(&self) -> UiState {
        UiState {
            send_rbf: self.settings.rbf,
            send_change_outputs: self.settings.change_outputs as i32,
            send_fee_rate: self.preset_fee_rate(),
            ..UiState::default()
        }
    }

    fn preset_fee_rate(&self) -> f32 {
        let est = match self.session() {
            Some(s) => s.client.fee_estimates(),
            None => self.chain.borrow().fee_estimates(),
        };
        fee_of(&est, self.settings.fee_preset as i32) as f32
    }

    fn policy(&self) -> SendPolicy {
        SendPolicy {
            spend_unconfirmed: self.settings.spend_unconfirmed,
            warn_fee_rate: self.settings.warn_fee_rate,
            warn_fee_percent: self.settings.warn_fee_percent,
            change_outputs: self.settings.change_outputs,
        }
    }

    /// Adds an open wallet as a new tab and makes it active.
    fn add_session(
        &mut self,
        w: Wallet,
        file: String,
        wallet_id: Option<WalletId>,
        encrypted: bool,
    ) {
        let g = self.ui.global::<WalletUi>();
        if let Some(s) = self.sessions.get_mut(self.active) {
            s.ui = UiState::save(&g);
        }
        // A reopened demo wallet's history becomes part of the demo chain,
        // so its coins exist there and can be spent.
        if w.demo {
            let txs: Vec<_> = w.transactions().map(|(t, h)| (t.clone(), h)).collect();
            if !txs.is_empty() {
                self.chain.borrow_mut().adopt(txs, w.tip());
            }
        }
        let client = self.make_client(&w);
        let mut s = Session::new(w, client, self.unit.clone(), file, wallet_id, encrypted);
        s.saved_version = s.wallet.borrow().version();
        self.sessions.push(s);
        self.active = self.sessions.len() - 1;
        self.fresh_ui_state().load(&g);
        self.sessions[self.active].sync();
        self.refresh();
    }

    /// Where the first configured Electrum server is. A proxy that cannot
    /// be used means no connection, never a direct one.
    /// The first server for wallets on `chain`.
    fn server_target(&self, chain: Chain) -> Result<Target, &'static str> {
        Ok(self.server_targets(chain)?.remove(0))
    }

    /// The servers a wallet on `chain` uses (at least one).
    fn server_targets(&self, chain: Chain) -> Result<Vec<Target>, &'static str> {
        let servers = self.settings.servers_for(chain.name());
        if servers.is_empty() {
            return Err("no Electrum server on for this network: add or turn one on in Settings");
        }
        let proxy = Proxy::parse(&self.settings.tor_proxy)
            .map_err(|_| "the proxy setting is invalid: fix it in Settings")?;
        Ok(servers
            .into_iter()
            .map(|srv| Target {
                host: srv.host.clone(),
                port: srv.port,
                tls: srv.tls,
                certs: self.certs.clone(),
                proxy: proxy.clone(),
                isolation: String::new(),
            })
            .collect())
    }

    /// The chain source for a wallet: the demo chain for demo wallets, the
    /// first configured Electrum server for the others, which starts from
    /// the transactions the wallet already has.
    fn make_client(&self, w: &Wallet) -> Box<dyn ChainSource> {
        if w.demo {
            return Box::new(DemoClient::new(self.chain.clone()));
        }
        let mut c: Box<dyn ChainSource> = match self.server_targets(w.chain) {
            Ok(mut t) if t.len() == 1 => Box::new(gallium_chain::electrum::ElectrumClient::new(
                t.remove(0),
                w.chain,
            )),
            Ok(t) => {
                use gallium_chain::multi::{Mode, MultiClient, Privacy};
                let tag = wallet_tag(w);
                // Decoys are paused (see PLAN.md): too costly for the server
                // as built; the setting is kept but not offered or used.
                let cached_decoys = Vec::new();
                Box::new(MultiClient::new(
                    t,
                    w.chain,
                    Privacy {
                        key: self.settings.key(),
                        wallet: tag,
                        cached_decoys,
                        mode: if self.settings.split_addresses {
                            Mode::Split
                        } else {
                            Mode::Compare
                        },
                        decoys_per_address: 0,
                    },
                ))
            }
            Err(e) => Box::new(NoServer(e)),
        };
        c.resume(w.known_txs());
        c
    }

    /// A wallet the signer created or opened: rebuilt from its public data.
    fn add_opened(
        &mut self,
        wallet: WalletId,
        file: String,
        encrypted: bool,
        data: &WalletData,
    ) -> Result<(), String> {
        let (w, _) = Wallet::restore(data, backend_of(data.demo)).map_err(|e| e.to_string())?;
        let empty = w.history().is_empty();
        // Opened or just created: the start tab makes way for it.
        self.leave_start_tab(true);
        self.add_session(w, file, Some(wallet), encrypted);
        self.ms_list_wallets();
        if data.demo && self.demo_mode && empty {
            self.fund_demo(self.sessions.len() - 1);
        }
        Ok(())
    }

    /// A demo wallet opened without any history gets something to spend:
    /// on the demo chain, two confirmed payments to each of its accounts
    /// (and one to each watched address).
    fn fund_demo(&mut self, idx: usize) {
        let spks: Vec<bitcoin::ScriptBuf> = {
            let mut w = self.sessions[idx].wallet.borrow_mut();
            let kcs: Vec<_> = w
                .keychains()
                .iter()
                .filter(|k| k.is_account())
                .map(|k| k.id)
                .collect();
            let mut out = Vec::new();
            for kc in kcs {
                for _ in 0..2 {
                    if let Some(id) = w.reveal(kc, false, gallium_core::wallet::DEFAULT_COMPARTMENT)
                    {
                        out.push(w.addr(id).spk.clone());
                    }
                }
            }
            out
        };
        if spks.is_empty() {
            return;
        }
        {
            let mut chain = self.chain.borrow_mut();
            for (i, spk) in spks.iter().enumerate() {
                let sats = 250_000 + 125_000 * (i as u64 % 4);
                chain.incoming(spk, Amount::from_sat(sats), ScriptType::P2wpkh);
            }
            chain.mine(1);
        }
        self.tick();
        self.set_note("Demo: the demo chain paid this new wallet a few coins.");
    }

    /// Screenshots only: a wallet made here, without the signer; never saved.
    fn create_wallet(&mut self, name: String) {
        let (mut w, _secrets) = Wallet::demo(Chain::Mainnet);
        w.name = name;
        w.dust_threshold = Amount::from_sat(self.settings.dust_threshold);
        self.add_session(w, String::new(), None, false);
    }

    fn set_note(&mut self, text: impl Into<String>) {
        self.note = Some((text.into(), Instant::now()));
        self.refresh_status();
    }

    /// Calls the signer about the wallet of tab `idx`; false (with a note)
    /// if the wallet is not open in the signer.
    /// Calls the signer about the wallet of tab `idx`. If the wallet is
    /// not open in the signer (it was restarted, or is not running), the
    /// signer is started, the wallet opened there again, and the call sent
    /// after that. False only for wallets that have no file.
    fn wallet_call(
        &mut self,
        idx: usize,
        req: impl FnOnce(WalletId) -> Request + 'static,
        purpose: impl FnOnce(String) -> Purpose,
    ) -> bool {
        let Some(s) = self.sessions.get(idx) else {
            return false;
        };
        if s.file.is_empty() {
            self.set_note("This wallet is not saved in the signer.");
            return false;
        }
        let file = s.file.clone();
        let p = purpose(file.clone());
        if let Some(id) = s.wallet_id {
            // The signer takes as the wallet's own only addresses it has
            // been told of: a transaction may use ones not saved yet.
            let save = matches!(p, Purpose::Psbt { .. })
                .then(|| self.sessions.get_mut(idx).filter(|s| s.dirty()))
                .flatten()
                .and_then(Session::save_call);
            if let Some((save, saved)) = save {
                self.signer.call(save, saved);
            }
            self.signer.call(req(id), p);
            return true;
        }
        self.deferred.push(Deferred {
            file: file.clone(),
            req: Box::new(req),
            purpose: p,
        });
        if self.signer.ready() {
            self.reattach(file);
        } else {
            // A new session reopens every wallet (fresh_session).
            self.signer.ensure_started();
            self.set_note("Starting the signer…");
        }
        true
    }

    /// Opens a wallet of an existing tab in the current signer session.
    fn reattach(&mut self, file: String) {
        if self.reattaching.insert(file.clone()) {
            self.signer.call(
                Request::OpenWallet {
                    file: file.clone(),
                    quiet: true,
                },
                Purpose::Reattach { file },
            );
        }
    }

    /// Sends (or, on `Err`, fails) the calls waiting for `file`.
    fn run_deferred(&mut self, file: &str, wallet: Result<WalletId, String>) {
        let (now, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.deferred)
            .into_iter()
            .partition(|d| d.file == file);
        self.deferred = keep;
        for d in now {
            match &wallet {
                Ok(id) => self.signer.call((d.req)(*id), d.purpose),
                Err(e) => self.answer(
                    d.purpose,
                    Response::Error {
                        code: gallium_pipe::ErrorCode::Failed,
                        message: e.clone(),
                    },
                ),
            }
        }
    }

    fn session_by_file(&mut self, file: &str) -> Option<&mut Session> {
        self.sessions.iter_mut().find(|s| s.file == file)
    }

    fn open_new_dialog(&mut self) {
        let d = NewWalletDialog::new().expect("dialog");
        d.set_name(format!("Demo wallet {}", self.sessions.len() + 1).into());
        d.on_create(with_app!(self.me, |a| a.new_dialog_create()));
        let weak = d.as_weak();
        d.on_dismiss(move || {
            if let Some(d) = weak.upgrade() {
                let _ = d.hide();
            }
        });
        let _ = d.show();
        self.new_dialog = Some(d);
    }

    /// Asks the signer for a new wallet; its password is set there.
    fn new_dialog_create(&mut self) {
        let Some(d) = &self.new_dialog else { return };
        let name = d.get_name().trim().to_string();
        if d.get_busy() || name.is_empty() {
            return;
        }
        d.set_busy(true);
        d.set_message("".into());
        let dust = self.settings.dust_threshold;
        self.signer
            .call(Request::CreateWallet { name, dust }, Purpose::Create);
    }

    /// "+": a start tab next to the wallet tabs (the wallet files, Open,
    /// Import and New), or the one already there.
    fn open_start_tab(&mut self) {
        if !self.sessions.is_empty() {
            let g = self.ui.global::<WalletUi>();
            if let Some(s) = self.sessions.get_mut(self.active) {
                s.ui = UiState::save(&g);
            }
            self.ui.set_start_tab(true);
            self.ui.set_start_active(true);
        }
        self.ui.set_files_message("".into());
        self.list_wallets();
    }

    /// Leaves the start tab for the active wallet (`close`: removes it).
    fn leave_start_tab(&mut self, close: bool) {
        if close {
            self.ui.set_start_tab(false);
        }
        if self.ui.get_start_active() {
            self.ui.set_start_active(false);
            if let Some(s) = self.sessions.get(self.active) {
                s.ui.load(&self.ui.global::<WalletUi>());
            }
        }
    }

    /// Asks the signer for the wallet files (no screen, no password).
    fn list_wallets(&mut self) {
        self.signer.call(Request::ListWallets, Purpose::List);
    }

    /// The signer's list of wallet files: into the start screen and the
    /// "+" dialog.
    fn fill_open_dialog(&mut self, dir: String, files: Vec<WalletFile>) {
        let rows: Vec<WalletFileRow> = files
            .iter()
            .map(|f| WalletFileRow {
                name: f.name.as_str().into(),
                network: f.network.as_str().into(),
                demo: f.demo,
                encrypted: f.encrypted,
                modified: fmt::date(f.modified).into(),
                file: f.file.as_str().into(),
                is_open: self.sessions.iter().any(|s| s.file == f.file),
            })
            .collect();
        let first = rows
            .iter()
            .position(|r| !r.is_open)
            .map(|i| i as i32)
            .unwrap_or(-1);
        let names: Vec<String> = files.into_iter().map(|f| f.file).collect();
        self.ui.set_files(vm(rows));
        self.ui.set_files_folder(dir.as_str().into());
        self.ui.set_file_selected(first);
        self.start_files = names;
    }

    /// Open on the start screen.
    fn open_start_file(&mut self) {
        if self.ui.get_files_busy() {
            return;
        }
        let i = self.ui.get_file_selected();
        let Some(file) = self.start_files.get(i.max(0) as usize).cloned() else {
            return;
        };
        if self.sessions.iter().any(|s| s.file == file) {
            return;
        }
        self.ui.set_files_busy(true);
        self.ui.set_files_message("".into());
        self.signer.call(
            Request::OpenWallet {
                file: file.clone(),
                quiet: false,
            },
            Purpose::Open { file },
        );
    }

    /// Renames (`Some(new name)`) or deletes (`None`) the selected
    /// start-screen wallet: the signer confirms either on its screen.
    fn edit_start_file(&mut self, name: Option<&str>) {
        if self.ui.get_files_busy() {
            return;
        }
        let i = self.ui.get_file_selected();
        let Some(file) = self.start_files.get(i.max(0) as usize).cloned() else {
            return;
        };
        if self.sessions.iter().any(|s| s.file == file) {
            return;
        }
        let req = match name {
            Some("") => return,
            Some(n) => Request::RenameWallet {
                file,
                name: n.to_string(),
            },
            None => Request::DeleteWallet { file },
        };
        self.ui.set_files_busy(true);
        self.ui.set_files_message("".into());
        self.signer.call(req, Purpose::FileEdit);
    }

    /// Saves every changed wallet and waits (a few seconds at most) for the
    /// signer to write them. For closing the app.
    fn save_all(&mut self) {
        for _ in 0..3 {
            let mut sent = false;
            for i in 0..self.sessions.len() {
                let s = &mut self.sessions[i];
                if s.dirty()
                    && !self.signer.saving(&s.file)
                    && let Some((req, p)) = s.save_call()
                {
                    self.signer.call(req, p);
                    sent = true;
                }
            }
            for (p, r) in self.signer.finish_saves(Duration::from_secs(10)) {
                self.answer(p, r);
            }
            if !sent {
                break;
            }
        }
    }

    /// Opens every wallet again in a new signer session (after a restart),
    /// keeping what this app has in memory.
    fn reattach_all(&mut self) {
        self.reattaching.clear();
        let files: Vec<String> = self
            .sessions
            .iter_mut()
            .filter(|s| !s.file.is_empty())
            .map(|s| {
                s.wallet_id = None;
                s.file.clone()
            })
            .collect();
        for file in files {
            self.reattach(file);
        }
    }

    // ------------------------------------------------------------ signer answers

    /// Applies the signer's answer to a call.
    fn answer(&mut self, purpose: Purpose, res: Response) {
        let error = match &res {
            Response::Error { message, .. } => Some(message.clone()),
            _ => None,
        };
        match (purpose, res) {
            (Purpose::List, Response::Wallets { dir, wallets }) => {
                self.fill_open_dialog(dir, wallets);
            }
            (Purpose::KeyFilePassword, Response::PasswordChanged { .. }) => {
                self.set_note("Key file password changed.");
            }
            (Purpose::KeyFiles, Response::KeyFiles { files }) => {
                self.key_files = files;
                self.fill_key_files();
            }
            (
                Purpose::Create,
                Response::Opened {
                    wallet,
                    file,
                    encrypted,
                    data,
                },
            ) => {
                if let Some(d) = self.new_dialog.take() {
                    let _ = d.hide();
                }
                if let Err(e) = self.add_opened(wallet, file, encrypted, &data) {
                    self.set_note(format!("Could not open the new wallet: {e}"));
                }
            }
            (
                Purpose::Open { .. },
                Response::Opened {
                    wallet,
                    file,
                    encrypted,
                    data,
                },
            ) => {
                // The start tab becomes the opened wallet's tab.
                let r = self.add_opened(wallet, file, encrypted, &data);
                self.ui.set_files_busy(false);
                if let Err(e) = &r {
                    self.ui.set_files_message(e.as_str().into());
                }
            }
            (Purpose::Switches | Purpose::SetSwitch, Response::Switches { switches }) => {
                if let Some(d) = &self.settings_dialog {
                    d.set_message("".into());
                }
                self.fill_switches(switches);
            }
            (Purpose::Switches, _) => {
                let e = error.unwrap_or_else(|| "unexpected answer".into());
                if let Some(d) = &self.settings_dialog {
                    d.set_switches_note(format!("Gallium Signer did not answer: {e}").into());
                }
            }
            (Purpose::SetSwitch, _) => {
                let e = error.unwrap_or_else(|| "unexpected answer".into());
                if let Some(d) = &self.settings_dialog {
                    d.set_ok(false);
                    d.set_message(format!("Not changed: {e}").into());
                }
                // Show the switches as they are.
                self.signer.call(Request::Switches, Purpose::Switches);
            }
            (Purpose::FileEdit, Response::Renamed { name }) => {
                self.ui.set_files_busy(false);
                self.set_note(format!("Renamed to “{name}”."));
                self.list_wallets();
            }
            (Purpose::FileEdit, Response::Deleted { to }) => {
                self.ui.set_files_busy(false);
                self.set_note(format!("Deleted: the file is now {to}"));
                self.list_wallets();
            }
            (Purpose::FileEdit, _) => {
                let e = error.unwrap_or_else(|| "unexpected answer".into());
                self.ui.set_files_busy(false);
                self.ui.set_files_message(e.as_str().into());
            }
            (Purpose::Open { file }, _) => {
                let e = error.unwrap_or_else(|| "unexpected answer".into());
                eprintln!("gallium: opening {file}: {e}");
                self.ui.set_files_busy(false);
                self.ui.set_files_message(e.as_str().into());
            }
            (
                Purpose::Reattach { file },
                Response::Opened {
                    wallet, encrypted, ..
                },
            ) => {
                self.reattaching.remove(&file);
                if let Some(s) = self.session_by_file(&file) {
                    s.wallet_id = Some(wallet);
                    s.encrypted = encrypted;
                }
                self.run_deferred(&file, Ok(wallet));
            }
            (Purpose::Save { file, version }, Response::Saved) => {
                if let Some(s) = self.session_by_file(&file) {
                    s.saved_version = s.saved_version.max(version);
                }
            }
            (Purpose::Password { file }, Response::PasswordChanged { encrypted }) => {
                if let Some(s) = self.session_by_file(&file) {
                    s.encrypted = encrypted;
                }
                self.set_note(if encrypted {
                    "Password set."
                } else {
                    "Encryption removed."
                });
                self.refresh();
                self.refresh_info();
            }
            (Purpose::Seed, Response::SeedShown) => {
                self.info_message("Seed words hidden again.", true)
            }
            (
                Purpose::Account { file },
                Response::Account {
                    name,
                    xpub,
                    path,
                    fingerprint,
                    script_type,
                },
            ) => {
                let r = self.add_account(&file, &name, &xpub, &path, &fingerprint, &script_type);
                match r {
                    Ok(()) => self.info_message("Account added.", true),
                    Err(e) => self.info_message(&e, false),
                }
                self.refresh_info();
                self.refresh_receive();
            }
            (
                Purpose::Import {
                    file,
                    types,
                    compartment,
                },
                Response::Imported { keys },
            ) => self.imported(&file, &types, compartment, keys),
            (
                Purpose::NewKey {
                    file,
                    script_type,
                    compartment,
                    label,
                },
                Response::Imported { keys },
            ) => self.new_key_added(&file, script_type, compartment, &label, keys),
            (
                Purpose::CreateWatch,
                Response::Opened {
                    wallet,
                    file,
                    encrypted,
                    data,
                },
            ) => {
                if let Some(d) = self.watch.take() {
                    let _ = d.hide();
                }
                self.close_wizard();
                if let Err(e) = self.add_opened(wallet, file, encrypted, &data) {
                    self.set_note(format!("Could not open the new wallet: {e}"));
                }
            }
            (
                Purpose::WizardKeys {
                    brain,
                    sweep,
                    chain,
                },
                Response::KeysReady { seed, keys },
            ) => self.wizard_keys_ready(brain, sweep, chain, seed, &keys),
            (
                Purpose::MsSeed { row, chain },
                Response::SeedReady {
                    seed, fingerprint, ..
                },
            ) => self.ms_seed_ready(row, chain, seed, &fingerprint),
            (Purpose::MsKey { row, seed }, Response::SeedKey { key }) => {
                self.ms_key(row, seed, key)
            }
            (Purpose::MsDevKey { row, device }, Response::SeedKey { key }) => {
                self.ms_dev_key(row, device, key)
            }
            (Purpose::SweepSign, Response::PsbtSigned { psbt }) => self.sweep_signed(&psbt),
            (
                Purpose::Satscard { chain },
                Response::Satscard {
                    card,
                    version: _,
                    active,
                    slots,
                },
            ) => self.satscard_read(SatscardRead {
                card,
                chain,
                active,
                slots,
            }),
            (
                Purpose::WizardSeed { typed, chain },
                Response::SeedReady {
                    seed,
                    fingerprint,
                    passphrase,
                    accounts,
                    electrum,
                    asks_passphrase,
                },
            ) => {
                if let Some(d) = &self.wizard {
                    d.set_device_passphrase(asks_passphrase.map_or(0, |on| 1 + i32::from(on)));
                }
                self.wizard_seed_ready(
                    typed,
                    chain,
                    seed,
                    &fingerprint,
                    passphrase,
                    accounts,
                    electrum.as_deref(),
                )
            }
            (Purpose::MoreAccounts { seed, asked, every }, Response::Accounts { accounts }) => {
                self.more_accounts(seed, &asked, every, accounts)
            }
            (
                Purpose::CreateSeed,
                Response::Opened {
                    wallet,
                    file,
                    encrypted,
                    data,
                },
            ) => {
                // The signer forgot the seed: it is in the wallet now.
                self.wiz_seed = None;
                let checks = self.ms_checks();
                self.close_wizard();
                match self.add_opened(wallet, file.clone(), encrypted, &data) {
                    Ok(_) => {
                        for c in checks {
                            self.note_check(&file, c);
                        }
                        self.open_signing_test(true)
                    }
                    Err(e) => self.set_note(format!("Could not open the new wallet: {e}")),
                }
            }
            (Purpose::TestSigning { file, row }, Response::SigningTested) => {
                let key = self
                    .signing_test
                    .as_ref()
                    .filter(|(f, _)| *f == file)
                    .and_then(|(_, d)| d.get_rows().row_data(row))
                    .and_then(|r| r.key.parse().ok());
                if let Some(fp) = key {
                    self.note_check(&file, Check::Signed(fp));
                }
                self.signing_tested(&file, row, 2, "It can sign for this wallet.".into())
            }
            (Purpose::Watch { file }, Response::Watched { keychains, errors }) => {
                self.watched(&file, &keychains, errors)
            }
            (Purpose::Address, Response::KeysExported { count }) => self.set_note(format!(
                "The signer shows {count} private key{} in its own window.",
                if count == 1 { "" } else { "s" }
            )),
            (Purpose::Message { no }, Response::MessageSigned { signature }) => {
                if let Some(d) = &self.message
                    && no == self.message_no
                {
                    d.set_signature(signature.into());
                    d.set_result("Signed.".into());
                    d.set_ok(true);
                }
            }
            (Purpose::Psbt { file }, Response::PsbtSigned { psbt }) => {
                self.finish_sign(&file, &psbt)
            }
            (purpose, _) => {
                let Some(e) = error else { return };
                match purpose {
                    Purpose::Create => {
                        if let Some(d) = &self.new_dialog {
                            d.set_busy(false);
                            d.set_message(e.into());
                        }
                    }
                    Purpose::Seed | Purpose::Account { .. } => self.info_message(&e, false),
                    // An older signer, or none: no key files to offer.
                    Purpose::KeyFiles => {}
                    // Every answer to these is handled above.
                    Purpose::Switches | Purpose::SetSwitch => {}
                    Purpose::KeyFilePassword => self.set_note(format!("Signer: {e}")),
                    Purpose::Address => self.set_note(format!("Signer: {e}")),
                    Purpose::TestSigning { file, row } => {
                        self.signing_tested(&file, row, 3, format!("Not passed: {e}"))
                    }
                    Purpose::CreateWatch | Purpose::Watch { .. } => {
                        if let Some(d) = &self.watch {
                            d.set_busy(false);
                            d.set_message(e.as_str().into());
                            d.set_ok(false);
                        }
                        if let Some(d) = &self.wizard {
                            d.set_busy(false);
                            d.set_message(e.into());
                            d.set_ok(false);
                        }
                    }
                    Purpose::WizardSeed { .. } => {
                        if let Some(d) = &self.wizard {
                            d.set_seed_busy(false);
                            d.set_seed_ok(false);
                            d.set_seed_status(e.into());
                        }
                    }
                    Purpose::MoreAccounts { seed, .. } => self.more_accounts_failed(seed, &e),
                    Purpose::CreateSeed | Purpose::SweepSign => {
                        self.sweep = None;
                        if let Some(d) = &self.wizard {
                            d.set_busy(false);
                            d.set_message(e.into());
                            d.set_ok(false);
                        }
                    }
                    Purpose::WizardKeys { .. } | Purpose::Satscard { .. } => {
                        if let Some(d) = &self.wizard {
                            d.set_seed_busy(false);
                            d.set_seed_ok(false);
                            if d.get_source() == 8 {
                                d.set_sweep_status(e.into());
                            } else {
                                d.set_seed_status(e.into());
                            }
                        }
                    }
                    Purpose::MsSeed { row, .. }
                    | Purpose::MsKey { row, .. }
                    | Purpose::MsDevKey { row, .. } => {
                        if let Some(r) = self.ms.get_mut(row) {
                            r.failed(e);
                        }
                        self.ms_refresh();
                    }
                    Purpose::Import { .. } => {
                        if let Some(d) = &self.import {
                            d.set_message(e.into());
                            d.set_ok(false);
                        }
                    }
                    Purpose::Message { no } => {
                        if let Some(d) = &self.message
                            && no == self.message_no
                        {
                            d.set_result(e.into());
                            d.set_ok(false);
                        }
                    }
                    Purpose::Psbt { .. } => {
                        if let Some(r) = &mut self.review {
                            // Stopped: no going on by itself.
                            r.pending = None;
                            r.dialog.set_busy(false);
                            r.dialog.set_error(format!("Not signed: {e}").into());
                        }
                    }
                    Purpose::Save { file, .. } => {
                        eprintln!("gallium: saving {file}: {e}");
                        self.set_note(format!("Saving failed: {e}"));
                    }
                    Purpose::Reattach { file } => {
                        eprintln!("gallium: reopening {file} in the signer: {e}");
                        self.reattaching.remove(&file);
                        self.set_note(format!("Not open in the signer: {e}"));
                        self.run_deferred(&file, Err(e));
                    }
                    Purpose::Password { .. }
                    | Purpose::NewKey { .. }
                    | Purpose::Ignore
                    | Purpose::List
                    | Purpose::FileEdit
                    | Purpose::Open { .. } => {
                        self.set_note(e);
                    }
                }
            }
        }
    }

    fn info_message(&self, text: &str, ok: bool) {
        if let Some(d) = &self.info {
            d.set_message(text.into());
            d.set_ok(ok);
        }
    }

    /// An account the signer derived: watched here by its xpub.
    fn add_account(
        &mut self,
        file: &str,
        name: &str,
        xpub: &str,
        path: &str,
        fingerprint: &str,
        script_type: &str,
    ) -> Result<(), String> {
        use bitcoin::bip32::{Fingerprint, Xpub};
        let xpub = Xpub::from_str(xpub).map_err(|e| e.to_string())?;
        let path = DerivationPath::from_str(path).map_err(|e| e.to_string())?;
        let fp = Fingerprint::from_str(fingerprint).map_err(|e| e.to_string())?;
        let st = ScriptType::parse(script_type).ok_or("unknown script type")?;
        let s = self.session_by_file(file).ok_or("the wallet was closed")?;
        let kc = s
            .wallet
            .borrow_mut()
            .add_account_xpub(name, xpub, path, fp, st);
        s.wallet.borrow_mut().recompute();
        s.recv_kcs.push(kc);
        Ok(())
    }

    /// Keys the signer stored in the vault: watched here by public key.
    fn imported(
        &mut self,
        file: &str,
        types: &[ScriptType],
        compartment: CompartmentId,
        keys: Vec<gallium_pipe::Imported>,
    ) {
        let mut ok = 0;
        let mut errors = Vec::new();
        if let Some(s) = self.sessions.iter().find(|s| s.file == file) {
            let mut w = s.wallet.borrow_mut();
            for (i, k) in keys.iter().enumerate() {
                let r = match (&k.pubkey, &k.error) {
                    (Some(pk), _) => bitcoin::PublicKey::from_str(pk)
                        .map_err(|e| e.to_string())
                        .and_then(|pk| {
                            w.import_pubkey(pk, types, compartment)
                                .map_err(|e| e.to_string())
                        }),
                    (None, e) => Err(e.clone().unwrap_or_else(|| "not imported".into())),
                };
                match r {
                    Ok(_) => ok += 1,
                    Err(e) => errors.push(format!("key {}: {e}", i + 1)),
                }
            }
            w.recompute();
        }
        if let Some(d) = &self.import {
            d.set_message(
                format!(
                    "Imported {ok} key{}.{}{}",
                    if ok == 1 { "" } else { "s" },
                    if errors.is_empty() { "" } else { " " },
                    errors.join("; ")
                )
                .into(),
            );
            d.set_ok(errors.is_empty());
        }
        self.refresh();
    }

    /// A new key the signer made and added: its address becomes the
    /// current receive address.
    fn new_key_added(
        &mut self,
        file: &str,
        t: ScriptType,
        compartment: CompartmentId,
        label: &str,
        keys: Vec<gallium_pipe::Imported>,
    ) {
        let Some(i) = self.sessions.iter().position(|s| s.file == file) else {
            return;
        };
        let r = (|| {
            let k = keys.first().ok_or("the signer added no key")?;
            let pk = match (&k.pubkey, &k.error) {
                (Some(pk), _) => bitcoin::PublicKey::from_str(pk).map_err(|e| e.to_string())?,
                (None, e) => return Err(e.clone().unwrap_or_else(|| "not added".into())),
            };
            let s = &self.sessions[i];
            let mut w = s.wallet.borrow_mut();
            let kc = w
                .import_pubkey(pk, &[t], compartment)
                .map_err(|e| e.to_string())?;
            w.recompute();
            let id = w
                .addresses()
                .iter()
                .find(|a| a.keychain == kc)
                .map(|a| a.id)
                .ok_or("the new key has no address")?;
            if !label.trim().is_empty() {
                w.set_address_label(id, label.trim());
            }
            Ok::<_, String>(id)
        })();
        match r {
            Ok(id) => {
                self.sessions[i].recv_current = Some(id);
                self.set_note("New key added: back it up as the signer showed it.");
            }
            Err(e) => self.set_note(format!("New key: {e}")),
        }
        self.refresh();
    }

    fn close_session(&mut self, i: usize) {
        if i >= self.sessions.len() {
            return;
        }
        let s = &mut self.sessions[i];
        if s.dirty()
            && let Some((req, p)) = s.save_call()
        {
            self.signer.call(req, p);
        }
        if let Some(wallet) = s.wallet_id {
            self.signer
                .call(Request::CloseWallet { wallet }, Purpose::Ignore);
        }
        self.sessions.remove(i);
        self.ms_list_wallets();
        if self.sessions.is_empty() {
            // The start screen is all there is now: no separate tab.
            self.ui.set_start_tab(false);
            self.ui.set_start_active(false);
            self.list_wallets();
        }
        if let Some(r) = &self.review
            && r.session == i
        {
            let _ = r.dialog.hide();
            self.review = None;
            self.close_tx_file();
        }
        let was_active = i == self.active;
        if i < self.active {
            self.active -= 1;
        }
        self.active = self.active.min(self.sessions.len().saturating_sub(1));
        if was_active && let Some(s) = self.sessions.get(self.active) {
            s.ui.load(&self.ui.global::<WalletUi>());
        }
        self.refresh();
    }

    fn tick(&mut self) {
        let (changed, answers) = self.signer.poll();
        if std::mem::take(&mut self.signer.session_ended) {
            // Its wallet ids are void: a new session numbers from 1 again.
            for s in &mut self.sessions {
                s.wallet_id = None;
            }
            self.reattaching.clear();
        }
        if std::mem::take(&mut self.signer.fresh_session) {
            self.reattach_all();
        }
        if std::mem::take(&mut self.signer.wants_front) {
            #[cfg(target_os = "linux")]
            let token = front::token::for_signer(self.ui.window());
            #[cfg(not(target_os = "linux"))]
            let token = None;
            self.signer.give_front(token);
        }
        for (p, r) in answers {
            self.answer(p, r);
        }
        if changed {
            self.refresh_status();
        }
        if let Some(rx) = &self.lookup_rx {
            match rx.try_recv() {
                Ok(r) => {
                    self.lookup_rx = None;
                    self.lookup_done(r);
                }
                Err(TryRecvError::Disconnected) => {
                    self.lookup_rx = None;
                    self.lookup_done(Err("the lookup stopped".into()));
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if let Some(rx) = &self.satscard_rx {
            match rx.try_recv() {
                Ok(r) => {
                    self.satscard_rx = None;
                    self.satscard_found(r);
                }
                Err(TryRecvError::Disconnected) => {
                    self.satscard_rx = None;
                    self.satscard_found(Err("the lookup stopped".into()));
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if let Some(rx) = &self.ms_look_rx {
            match rx.try_recv() {
                Ok(drives) => {
                    self.ms_look_rx = None;
                    self.ms_drives_found(drives);
                }
                Err(TryRecvError::Disconnected) => {
                    self.ms_look_rx = None;
                    self.ms_drives_found(Vec::new());
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if let Some(rx) = &self.backup_rx {
            match rx.try_recv() {
                Ok(drives) => {
                    self.backup_rx = None;
                    self.backup_found(drives);
                }
                Err(TryRecvError::Disconnected) => {
                    self.backup_rx = None;
                    self.backup_found(Vec::new());
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if let Some(rx) = &self.sweep_rx {
            match rx.try_recv() {
                Ok(r) => {
                    self.sweep_rx = None;
                    self.sweep_found(r);
                }
                Err(TryRecvError::Disconnected) => {
                    self.sweep_rx = None;
                    self.sweep_found(Err("the lookup stopped".into()));
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        for i in 0..self.sessions.len() {
            let s = &mut self.sessions[i];
            s.sync();
            // Looked at while off too: turned on, it starts from there.
            let news = s.news();
            if self.settings.notify {
                self.notifier.add(s.key, news);
            }
            if s.dirty()
                && s.last_save.elapsed() >= Duration::from_secs(AUTOSAVE_SECS)
                && !self.signer.saving(&s.file)
                && let Some((req, p)) = s.save_call()
            {
                self.signer.call(req, p);
            }
        }
        self.notify();
        // Certificates the connections (and one-shot lookups) wait on.
        self.ask_certs();
        if self
            .alerts_dialog
            .as_ref()
            .is_some_and(|d| d.window().is_visible())
            && self.alert_count() != self.alerts_seen
        {
            self.fill_alerts();
        }
        if let Some(s) = self.session()
            && s.wallet.borrow().version() != s.seen_version
        {
            self.refresh();
        }
        self.refresh_status();
    }

    // ------------------------------------------------------------ refresh

    /// Fills everything the main window shows for the active wallet.
    fn refresh(&mut self) {
        let tabs: Vec<WalletTab> = self
            .sessions
            .iter()
            .map(|s| {
                let w = s.wallet.borrow();
                WalletTab {
                    name: w.name.as_str().into(),
                    network: w.chain.name().into(),
                    demo: w.demo,
                    lock: if s.encrypted { "🔒" } else { "" }.into(),
                }
            })
            .collect();
        self.ui.set_wallets(vm(tabs));
        self.ui.set_active(self.active as i32);
        self.refresh_menus();
        let Some(s) = self.session() else {
            self.refresh_status();
            return;
        };
        let unit = self.unit.get();
        let g = self.ui.global::<WalletUi>();
        g.set_unit(fmt::unit_name(unit).into());
        {
            let w = s.wallet.borrow();
            let comps = w.compartments();
            let names: Vec<SharedString> = comps.iter().map(|c| c.name.as_str().into()).collect();
            let mut filter_names: Vec<SharedString> = vec!["All compartments".into()];
            filter_names.extend(names.iter().cloned());
            g.set_compartment_names(vm(names));
            g.set_compartment_filter_names(vm(filter_names));
            g.set_compartments(vm(comps
                .iter()
                .map(|c| Choice {
                    id: c.id as i32,
                    name: c.name.as_str().into(),
                    color: fmt::rgb(c.color),
                })
                .collect()));
            let amt = |v: u64| -> SharedString {
                if v == 0 {
                    "".into()
                } else {
                    fmt::plain(v, unit).into()
                }
            };
            g.set_comp_rows(vm(comps
                .iter()
                .map(|c| {
                    let b = w.balance(c.id);
                    CompRow {
                        id: c.id as i32,
                        name: c.name.as_str().into(),
                        color: fmt::rgb(c.color),
                        confirmed: amt(b.confirmed),
                        unconfirmed: amt(b.unconfirmed),
                        frozen: amt(b.frozen),
                        total: fmt::plain(b.total(), unit).into(),
                        coins: b.coins as i32,
                    }
                })
                .collect()));
        }
        self.refresh_history();
        self.refresh_coins();
        self.refresh_addresses();
        self.refresh_receive();
        self.refresh_send();
        self.refresh_status();
        let v = self
            .session()
            .map(|s| s.wallet.borrow().version())
            .unwrap_or(0);
        if let Some(s) = self.sessions.get_mut(self.active) {
            s.seen_version = v;
        }
    }

    fn filter(&self, idx: i32) -> Option<CompartmentId> {
        let s = self.session()?;
        if idx <= 0 {
            return None;
        }
        s.wallet
            .borrow()
            .compartments()
            .get(idx as usize - 1)
            .map(|c| c.id)
    }

    /// The selected compartment's colour.
    fn set_comp_color(&mut self, rgb: [u8; 3]) {
        let g = self.ui.global::<WalletUi>();
        let idx = g.get_comp_selected();
        if let Some(s) = self.sessions.get(self.active) {
            let mut w = s.wallet.borrow_mut();
            if let Some(id) = w.compartments().get(idx as usize).map(|c| c.id) {
                w.set_compartment_color(id, rgb);
            }
        }
        g.set_comp_hex(format!("#{:02x}{:02x}{:02x}", rgb[0], rgb[1], rgb[2]).into());
    }

    fn comp_at(&self, idx: i32) -> CompartmentId {
        self.session()
            .and_then(|s| {
                s.wallet
                    .borrow()
                    .compartments()
                    .get(idx.max(0) as usize)
                    .map(|c| c.id)
            })
            .unwrap_or(0)
    }

    fn comp_index(&self, id: CompartmentId) -> i32 {
        self.session()
            .and_then(|s| {
                s.wallet
                    .borrow()
                    .compartments()
                    .iter()
                    .position(|c| c.id == id)
            })
            .unwrap_or(0) as i32
    }

    fn refresh_history(&self) {
        let Some(s) = self.session() else { return };
        let g = self.ui.global::<WalletUi>();
        s.history.refresh(
            self.filter(g.get_history_filter()),
            g.get_history_search().as_str(),
        );
        g.set_history(ModelRc::from(
            s.history.clone() as Rc<dyn slint::Model<Data = _>>
        ));
        g.set_history_count(format!("{} transactions", s.history.len()).into());
        self.refresh_dashboard();
    }

    /// The summary and balance chart on top of History (whole wallet).
    fn refresh_dashboard(&self) {
        let Some(s) = self.session() else { return };
        let g = self.ui.global::<WalletUi>();
        let unit = self.unit.get();
        let w = s.wallet.borrow();
        let b = w.total_balance();
        g.set_dash_balance(fmt::amount(b.total(), unit).into());
        // Replaced and conflicted transactions never confirm: not pending.
        let pending: Vec<_> = w
            .history()
            .iter()
            .filter(|t| t.height.is_none() && t.replaced_by.is_none() && !t.conflicted)
            .collect();
        let pending_sum: i64 = pending.iter().map(|t| t.delta).sum();
        g.set_dash_unconfirmed(
            if pending.is_empty() {
                "none".to_string()
            } else {
                format!(
                    "{}  ({} transaction{})",
                    fmt::signed(pending_sum, unit),
                    pending.len(),
                    if pending.len() == 1 { "" } else { "s" }
                )
            }
            .into(),
        );
        g.set_dash_frozen(if b.frozen > 0 {
            fmt::amount(b.frozen, unit).into()
        } else {
            SharedString::new()
        });
        g.set_dash_watched(if b.watched > 0 {
            fmt::amount(b.watched, unit).into()
        } else {
            SharedString::new()
        });
        g.set_dash_txs(fmt::count(w.history().len() as u64).into());
        let now = if w.demo {
            self.chain.borrow().tip_time()
        } else {
            gallium_chain::electrum::now().max(w.tip_time())
        };
        match crate::chart::build(w.history(), now, unit) {
            Some(c) => {
                g.set_chart_path(c.path.into());
                g.set_chart_y_ticks(vm(c
                    .y_ticks
                    .into_iter()
                    .map(|t| ChartTick {
                        pos: t.pos,
                        label: t.label.into(),
                    })
                    .collect()));
                g.set_chart_x_ticks(vm(c
                    .x_ticks
                    .into_iter()
                    .map(|t| ChartTick {
                        pos: t.pos,
                        label: t.label.into(),
                    })
                    .collect()));
                g.set_chart_points(vm(c
                    .points
                    .into_iter()
                    .map(|p| ChartPoint {
                        x: p.x,
                        y: p.y,
                        tip: p.tip.into(),
                    })
                    .collect()));
            }
            None => {
                g.set_chart_path(SharedString::new());
                g.set_chart_points(vm(Vec::new()));
            }
        }
    }

    fn refresh_coins(&self) {
        let Some(s) = self.session() else { return };
        let g = self.ui.global::<WalletUi>();
        s.coins
            .refresh(self.filter(g.get_coins_filter()), g.get_coins_hide_frozen());
        g.set_coins(ModelRc::from(
            s.coins.clone() as Rc<dyn slint::Model<Data = _>>
        ));
        self.refresh_coin_selection();
    }

    fn refresh_coin_selection(&self) {
        let Some(s) = self.session() else { return };
        let g = self.ui.global::<WalletUi>();
        let w = s.wallet.borrow();
        let sel = s.coins.selected.borrow();
        let sum: u64 = sel
            .iter()
            .filter_map(|op| w.utxo(op))
            .map(|u| u.txout.value.to_sat())
            .sum();
        let mut comps: Vec<_> = sel
            .iter()
            .filter_map(|op| w.utxo(op))
            .map(|u| u.compartment)
            .collect();
        comps.sort();
        comps.dedup();
        g.set_coins_summary(
            format!(
                "{} coins · {} selected ({})",
                s.coins.len(),
                sel.len(),
                fmt::amount(sum, self.unit.get())
            )
            .into(),
        );
        g.set_coins_any_selected(!sel.is_empty());
        g.set_coins_mixed(comps.len() > 1);
    }

    fn refresh_addresses(&self) {
        let Some(s) = self.session() else { return };
        let g = self.ui.global::<WalletUi>();
        let kind = match g.get_addr_kind() {
            1 => AddrKind::Change,
            _ => AddrKind::Receiving,
        };
        s.addrs
            .sort
            .set((g.get_addr_sort_col(), g.get_addr_sort_asc()));
        s.addrs.refresh(
            kind,
            self.filter(g.get_addr_filter()),
            g.get_addr_show_unused(),
            g.get_addr_search().as_str(),
        );
        g.set_addresses(ModelRc::from(
            s.addrs.clone() as Rc<dyn slint::Model<Data = _>>
        ));
        g.set_addresses_count(format!("{} addresses", s.addrs.len()).into());
        let (accounts, far) = {
            let w = s.wallet.borrow();
            let change = kind == AddrKind::Change;
            (w.derived_accounts(), w.beyond_restore(change))
        };
        g.set_addr_accounts(accounts as i32);
        g.set_addr_far(far);
        g.set_addr_device(
            s.wallet
                .borrow()
                .hardware()
                .filter(|d| gallium_core::types::has_screen(d))
                .map(gallium_core::types::device_name)
                .unwrap_or_default()
                .into(),
        );
        g.set_can_import_keys(s.wallet.borrow().is_key_wallet());
        self.refresh_menus();
        g.set_key_files(vm(wallet_key_files(&s.wallet.borrow())
            .into_iter()
            .map(|fp| SharedString::from(format!("key file [{fp}]")))
            .collect()));
        g.set_addr_key_devices(vm(hw_key_devices(&s.wallet.borrow())
            .into_iter()
            .map(|(_, l)| SharedString::from(l))
            .collect()));
        self.refresh_addr_selection(false);
    }

    /// Ten more addresses of the kind listed, for every account; nothing
    /// that would hide them stays set.
    fn more_addresses(&mut self) {
        let g = self.ui.global::<WalletUi>();
        let Some(s) = self.session() else { return };
        let change = g.get_addr_kind() == 1;
        if !s.wallet.borrow_mut().derive_more(change, 10) {
            return;
        }
        g.set_addr_show_unused(true);
        g.set_addr_filter(0);
        g.set_addr_search("".into());
        self.refresh_addresses();
    }

    fn refresh_addr_selection(&self, load_label: bool) {
        let Some(s) = self.session() else { return };
        let g = self.ui.global::<WalletUi>();
        g.set_addr_selected_count(s.addrs.selected.borrow().len() as i32);
        let id = g.get_addr_selected_id();
        let w = s.wallet.borrow();
        let n = w.addresses().len();
        g.set_addr_selected_spendable(
            s.addrs
                .selected
                .borrow()
                .iter()
                .chain((id >= 0).then_some(id as usize).as_ref())
                .all(|&a| a < n && w.can_build(a)),
        );
        g.set_addr_selected_exportable(
            s.addrs
                .selected
                .borrow()
                .iter()
                .any(|&a| a < n && w.can_export_key(a)),
        );
        if id < 0 || id as usize >= w.addresses().len() {
            g.set_addr_selected_id(-1);
            return;
        }
        let a = w.addr(id as usize);
        let kc = &w.keychains()[a.keychain as usize];
        g.set_addr_selected_text(fmt::shown(a.address.to_string()).into());
        g.set_addr_selected_info(
            format!(
                "{} · {} · path {} · {} transactions",
                a.script_type.label(),
                kc.origin(),
                a.path_string(),
                a.tx_count
            )
            .into(),
        );
        if load_label {
            g.set_addr_label(a.label.as_str().into());
        }
    }

    fn refresh_receive(&self) {
        let Some(s) = self.session() else { return };
        let g = self.ui.global::<WalletUi>();
        let w = s.wallet.borrow();
        g.set_recv_types(vm(if w.is_key_wallet() {
            // New keys: any single-key address type.
            ScriptType::ALL
                .iter()
                .map(|t| SharedString::from(t.label()))
                .collect()
        } else {
            s.recv_kcs
                .iter()
                .map(|&k| {
                    let k = &w.keychains()[k as usize];
                    SharedString::from(format!("{}  ·  {}", k.name, k.origin()))
                })
                .collect()
        }));
        g.set_recv_current_id(s.recv_current.map(|i| i as i32).unwrap_or(-1));
        match s.recv_current {
            Some(id) => {
                let a = w.addr(id);
                let addr = fmt::shown(a.address.to_string());
                g.set_recv_has_address(true);
                g.set_recv_address(addr.as_str().into());
                g.set_recv_lines(vm(addr_lines(&addr, 6)));
                let comp = w
                    .compartment(a.compartment)
                    .map(|c| c.name.as_str())
                    .unwrap_or("?");
                let path = w.keychains()[a.keychain as usize].path_text(a.path);
                g.set_recv_info(
                    format!("{} · {path} · compartment {comp}", a.script_type.label()).into(),
                );
                g.set_recv_qr(qr::image(&addr));
                g.set_recv_used(a.tx_count > 0);
            }
            None => g.set_recv_has_address(false),
        }
        let comp = self.comp_at(g.get_recv_comp());
        // Newest handed-out address first.
        let mut given: Vec<_> = w
            .addresses()
            .iter()
            .filter(|a| a.revealed && !a.is_change() && a.compartment == comp)
            .collect();
        given.sort_by_key(|a| std::cmp::Reverse((a.revealed_seq, a.id)));
        let list: Vec<RecvRow> = given
            .into_iter()
            .take(500)
            .map(|a| RecvRow {
                id: a.id as i32,
                address: fmt::shown(a.address.to_string()).into(),
                kind: a.script_type.short().into(),
                used: if a.tx_count > 0 {
                    format!("{} tx", a.tx_count).into()
                } else {
                    "unused".into()
                },
                label: a.label.as_str().into(),
                frozen: a.frozen,
            })
            .collect();
        g.set_recv_list(vm(list));
    }

    /// `anyway`: also after so many unused ones that restoring from the
    /// seed would not find it by itself (said first).
    fn recv_new(&mut self, anyway: bool) {
        let g = self.ui.global::<WalletUi>();
        let comp = self.comp_at(g.get_recv_comp());
        let Some(s) = self.sessions.get_mut(self.active) else {
            return;
        };
        if s.wallet.borrow().is_key_wallet() {
            // A wallet of private keys: a new key, made on the signer.
            let t = ScriptType::ALL[g.get_recv_type().clamp(0, 3) as usize];
            let label = g.get_recv_label().trim().to_string();
            self.wallet_call(
                self.active,
                move |wallet| Request::NewKey {
                    wallet,
                    script_type: t.short().to_string(),
                },
                move |file| Purpose::NewKey {
                    file,
                    script_type: t,
                    compartment: comp,
                    label,
                },
            );
            self.set_note("Make the new key on the signer…");
            return;
        }
        let Some(&kc) = s.recv_kcs.get(g.get_recv_type().max(0) as usize) else {
            return;
        };
        let unused = s.wallet.borrow().unused_before_next(kc);
        if unused >= RESTORE_GAP && !anyway {
            g.set_recv_gap(gap_warning(unused).into());
            return;
        }
        g.set_recv_gap("".into());
        let id = s.wallet.borrow_mut().reveal(kc, false, comp);
        if let Some(id) = id {
            let label = g.get_recv_label();
            if !label.trim().is_empty() {
                s.wallet.borrow_mut().set_address_label(id, label.trim());
            }
        }
        s.recv_current = id;
        self.refresh_receive();
    }

    // ------------------------------------------------------------ send

    /// Parses the Send form. With `require_amount` false (live checking), a
    /// single recipient without an amount is accepted.
    fn send_recipients(&self, w: &Wallet, require_amount: bool) -> Result<Vec<Recipient>, String> {
        let g = self.ui.global::<WalletUi>();
        let unit = self.unit.get();
        let to = g.get_send_to();
        let lines: Vec<&str> = to
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let payee = |s: &str| gallium_core::uri::payee(s, w.network());
        // A link's own amount is the one to pay, or none is paid.
        let agrees = |asked: Option<Amount>, amount: Option<Amount>| match asked {
            Some(a) if amount != Some(a) => Err(format!(
                "the link asks for {}, not this amount",
                fmt::amount(a.to_sat(), unit)
            )),
            _ => Ok(()),
        };
        // A link with parameters is one payment, commas and all.
        let link = |s: &str| gallium_core::uri::is_uri(s) && s.contains('?');
        match lines.as_slice() {
            [] => Err(String::new()),
            [one] if !one.contains(',') || link(one) => {
                let (address, asked) = payee(one)?;
                let amount = if g.get_send_max() {
                    None
                } else {
                    let a = g.get_send_amount();
                    if a.trim().is_empty() {
                        if require_amount {
                            return Err("Enter an amount, or tick Max.".into());
                        }
                        return Ok(vec![Recipient {
                            address,
                            amount: None,
                        }]);
                    }
                    Some(Amount::from_sat(
                        fmt::parse_amount(&a, unit)
                            .ok_or_else(|| format!("invalid amount \"{a}\""))?,
                    ))
                };
                agrees(asked, amount)?;
                Ok(vec![Recipient { address, amount }])
            }
            many => many
                .iter()
                .enumerate()
                .map(|(i, l)| {
                    let (a, v) = gallium_core::uri::payment_line(l)
                        .ok_or(format!("line {}: expected \"address, amount\"", i + 1))?;
                    let at = |e| format!("line {}: {e}", i + 1);
                    let (address, asked) = payee(a).map_err(at)?;
                    let v = v.trim();
                    let amount = if v == "!" {
                        None
                    } else {
                        Some(Amount::from_sat(
                            fmt::parse_amount(v, unit)
                                .ok_or(format!("line {}: invalid amount \"{v}\"", i + 1))?,
                        ))
                    };
                    agrees(asked, amount).map_err(at)?;
                    Ok(Recipient { address, amount })
                })
                .collect(),
        }
    }

    fn refresh_send(&self) {
        let Some(s) = self.session() else { return };
        let g = self.ui.global::<WalletUi>();
        let unit = self.unit.get();
        let w = s.wallet.borrow();
        let comp = self.comp_at(g.get_send_comp());
        g.set_send_spendable(spendable_text(&w, comp, &s.send_coins, &self.policy(), unit).into());

        let manual = !s.send_coins.is_empty();
        g.set_send_manual(manual);
        let coins: Vec<_> = s.send_coins.iter().filter_map(|op| w.utxo(op)).collect();
        let sum: u64 = coins.iter().map(|u| u.txout.value.to_sat()).sum();
        g.set_send_coins_text(if manual {
            format!(
                "{} selected coins ({})",
                coins.len(),
                fmt::amount(sum, unit)
            )
            .into()
        } else {
            "Automatic, from this compartment only".into()
        });
        g.set_send_mixing_needed(manual && coins.iter().any(|u| u.compartment != comp));

        let est = s.client.fee_estimates();
        g.set_fee_slow(est.slow as f32);
        g.set_fee_normal(est.normal as f32);
        g.set_fee_fast(est.fast as f32);
        g.set_send_fee_text(format!("{:.1} sat/vB", g.get_send_fee_rate()).into());

        g.set_send_pay_many(
            g.get_send_to()
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count()
                > 1
                || g.get_send_to().contains(','),
        );
        drop(w);
        self.apply_payment_link();
        let w = s.wallet.borrow();
        match self.send_recipients(&w, false) {
            Ok(r) => {
                let total: u64 = r.iter().filter_map(|r| r.amount).map(|a| a.to_sat()).sum();
                let max = r.iter().any(|r| r.amount.is_none());
                let text = if r.len() == 1 {
                    let a = &r[0].address;
                    let kind = match a.address_type() {
                        Some(bitcoin::AddressType::P2pkh) => "legacy",
                        Some(bitcoin::AddressType::P2sh) => "script hash",
                        Some(bitcoin::AddressType::P2wpkh) => "native segwit",
                        Some(bitcoin::AddressType::P2wsh) => "segwit script",
                        Some(bitcoin::AddressType::P2tr) => "taproot",
                        _ => "address",
                    };
                    let own = w
                        .addr_by_spk(&a.script_pubkey())
                        .map(|o| {
                            format!(
                                " · your own address ({})",
                                w.compartment(o.compartment)
                                    .map(|c| c.name.as_str())
                                    .unwrap_or("?")
                            )
                        })
                        .unwrap_or_default();
                    format!("✔ {} address{own}", kind)
                } else {
                    format!(
                        "✔ {} recipients · {}{}",
                        r.len(),
                        fmt::amount(total, unit),
                        if max { " + everything else" } else { "" }
                    )
                };
                let note = self
                    .uri_note
                    .borrow()
                    .as_ref()
                    .filter(|(a, _)| g.get_send_to().trim() == a)
                    .map(|(_, n)| format!("  ·  {n}"))
                    .unwrap_or_default();
                g.set_send_check(format!("{text}{note}").into());
                g.set_send_check_ok(true);
            }
            Err(e) => {
                g.set_send_check(if e.is_empty() {
                    "".into()
                } else {
                    format!("✘ {e}").into()
                });
                g.set_send_check_ok(false);
            }
        }
    }

    /// A pasted `bitcoin:` link (BIP21) fills address, amount and description.
    fn apply_payment_link(&self) {
        let g = self.ui.global::<WalletUi>();
        let text = g.get_send_to();
        let line = text.trim();
        if !gallium_core::uri::is_uri(line) || line.contains('\n') {
            return;
        }
        match gallium_core::uri::parse(line) {
            Ok(u) => {
                let addr = u.address.assume_checked_ref().to_string();
                let mut note = vec!["bitcoin: link".to_string()];
                if let Some(a) = u.amount {
                    let v = match self.unit.get() {
                        Unit::Btc => {
                            let s = format!("{:.8}", a.to_btc());
                            s.trim_end_matches('0').trim_end_matches('.').to_string()
                        }
                        Unit::Sat => a.to_sat().to_string(),
                    };
                    g.set_send_amount(v.into());
                    g.set_send_max(false);
                    note.push(format!(
                        "amount {}",
                        fmt::amount(a.to_sat(), self.unit.get())
                    ));
                }
                let desc = u.label.clone().or(u.message.clone());
                if let Some(d) = desc
                    && g.get_send_desc().trim().is_empty()
                {
                    note.push(format!("\"{d}\""));
                    g.set_send_desc(d.into());
                }
                g.set_send_to(addr.as_str().into());
                *self.uri_note.borrow_mut() = Some((addr, note.join(", ")));
            }
            Err(e) => {
                g.set_send_error(format!("Payment link: {e}").into());
            }
        }
    }

    fn send_clear(&mut self) {
        let g = self.ui.global::<WalletUi>();
        *self.uri_note.borrow_mut() = None;
        g.set_send_rbf(self.settings.rbf);
        g.set_send_change_outputs(self.settings.change_outputs as i32);
        g.set_send_fee_rate(self.preset_fee_rate());
        g.set_send_to("".into());
        g.set_send_desc("".into());
        g.set_send_amount("".into());
        g.set_send_max(false);
        g.set_send_allow_mixing(false);
        g.set_send_mix_confirm("".into());
        g.set_send_error("".into());
        if let Some(s) = self.sessions.get_mut(self.active) {
            s.send_coins.clear();
        }
        self.refresh_send();
    }

    fn send_pay(&mut self) {
        let g = self.ui.global::<WalletUi>();
        let Some(s) = self.session() else { return };
        let result = {
            let w = s.wallet.borrow();
            self.send_recipients(&w, true).and_then(|recipients| {
                let comp = self.comp_at(g.get_send_comp());
                let allow_mixing = g.get_send_allow_mixing() && g.get_send_mix_confirm().trim() == "MIX";
                if g.get_send_mixing_needed() && !allow_mixing {
                    return Err("Selected coins come from other compartments: confirm mixing (type MIX) or use automatic selection.".into());
                }
                let req = SendRequest {
                    compartment: comp,
                    coins: if s.send_coins.is_empty() {
                        CoinChoice::Auto
                    } else {
                        CoinChoice::Manual(s.send_coins.clone())
                    },
                    recipients,
                    fee_rate: g.get_send_fee_rate() as f64,
                    rbf: g.get_send_rbf(),
                    allow_mixing,
                    policy: SendPolicy {
                        change_outputs: g.get_send_change_outputs().clamp(1, 8) as u32,
                        ..self.policy()
                    },
                };
                w.build(&req).map_err(|e| e.to_string())
            })
        };
        match result {
            Ok(draft) => {
                g.set_send_error("".into());
                self.open_review(draft, g.get_send_desc().to_string());
            }
            Err(e) if e.is_empty() => g.set_send_error("Enter a recipient.".into()),
            Err(e) => g.set_send_error(e.into()),
        }
    }

    fn open_review(&mut self, draft: Draft, label: String) {
        self.close_tx_file();
        if let Some(r) = self.review.take() {
            let _ = r.dialog.hide();
        }
        let Some(s) = self.session() else { return };
        let unit = self.unit.get();
        let d = ReviewDialog::new().expect("dialog");
        d.on_copy(with_app!(self.me, |a, text: SharedString| a.copy(text.as_str())));
        {
            let w = s.wallet.borrow();
            let comp = w
                .compartment(draft.compartment)
                .map(|c| c.name.clone())
                .unwrap_or_default();
            let mut fields = vec![
                field("From", comp.clone()),
                field("Sending out", fmt::amount(draft.external_amount, unit)),
                field(
                    "Fee",
                    format!(
                        "{}  ·  {:.1} sat/vB  ·  {:.0} vB",
                        fmt::sats(draft.fee),
                        draft.fee_rate,
                        draft.vsize
                    ),
                ),
            ];
            if !draft.change.is_empty() {
                let v: u64 = draft
                    .change
                    .iter()
                    .map(|(vout, _)| draft.psbt.unsigned_tx.output[*vout].value.to_sat())
                    .sum();
                let n = draft.change.len();
                let split = if n > 1 {
                    format!("  ·  split into {n} outputs")
                } else {
                    String::new()
                };
                fields.push(field(
                    "Change back to",
                    format!("{comp}  ·  {}{split}", fmt::amount(v, unit)),
                ));
            }
            if let Some(old) = draft.replaces {
                fields.push(field(
                    "Replaces",
                    format!(
                        "{}  ·  dropped once this one is accepted",
                        fmt::short(&old.to_string())
                    ),
                ));
            }
            if let Some(p) = draft.parent
                && let Some(t) = w.tx(&p)
            {
                let pfee = w.summary(&p).and_then(|s| s.fee);
                let rate = gallium_core::bump::package_rate(
                    pfee.unwrap_or(0),
                    t.tx.vsize() as f64,
                    &draft,
                );
                fields.push(field(
                    "Pays for",
                    format!(
                        "{}  ·  together {rate:.1} sat/vB{}",
                        fmt::short(&p.to_string()),
                        if pfee.is_none() { " or more" } else { "" }
                    ),
                ));
            }
            fields.push(field(
                "Replaceable",
                if draft.psbt.unsigned_tx.is_explicitly_rbf() {
                    "yes (RBF)"
                } else {
                    "no"
                },
            ));
            fields.push(field(
                "Signer",
                "Gallium Signer: check it there, then hold ✓ to sign",
            ));
            d.set_fields(vm(fields));
            d.set_warnings(vm(draft
                .warnings
                .iter()
                .map(|w| SharedString::from(w.as_str()))
                .collect()));
            let (ins, outs) = flow_cards(&w, &draft.flow, unit);
            d.set_inputs(vm(ins));
            d.set_outputs(vm(outs));
            d.set_label(label.into());
        }
        d.on_cancel(with_app!(self.me, |a| {
            a.close_tx_file();
            if let Some(r) = a.review.take() {
                let _ = r.dialog.hide();
                if r.sending.unsure() {
                    // Recorded: not to be paid again from the form.
                    a.send_clear();
                    a.ui.global::<WalletUi>().set_tab(TAB_HISTORY);
                }
            }
        }));
        let session = self.active;
        d.on_show_address(with_app!(self.me, |a, id: i32| a.show_flow_address(session, id)));
        d.on_copy_psbt(with_app!(self.me, |a| {
            if let Some(text) = a.review.as_ref().map(|r| r.psbt.to_string()) {
                a.review_left();
                a.copy(&text);
                a.set_note("PSBT copied (base64).");
            }
        }));
        d.on_paste_psbt(with_app!(self.me, |a| a.review_paste()));
        d.on_files(with_app!(self.me, |a| a.open_tx_file()));
        d.on_sign(with_app!(self.me, |a| a.review_sign()));
        d.on_sign_device(with_app!(self.me, |a, i: i32| a.review_sign_device(i)));
        d.on_sign_next(with_app!(self.me, |a| a.review_sign_next()));
        d.on_sign_other(with_app!(self.me, |a| {
            if let Some(i) = a.review_other() {
                a.review_sign_with(i);
            }
        }));
        d.on_broadcast(with_app!(self.me, |a| a.review_broadcast(false)));
        d.on_broadcast_other(with_app!(self.me, |a| a.review_broadcast(true)));
        d.on_copy_raw(with_app!(self.me, |a| {
            let hex = a.review.as_ref().map(|r| {
                // Inputs signed so far carry their signatures.
                let mut p = r.psbt.clone();
                gallium_core::device::finalize(&mut p);
                let mut tx = p.unsigned_tx.clone();
                for (txin, pin) in tx.input.iter_mut().zip(&p.inputs) {
                    if let Some(s) = &pin.final_script_sig {
                        txin.script_sig = s.clone();
                    }
                    if let Some(w) = &pin.final_script_witness {
                        txin.witness = w.clone();
                    }
                }
                bitcoin::consensus::encode::serialize_hex(&tx)
            });
            if let Some(hex) = hex {
                a.review_left();
                a.copy(&hex);
                a.set_note(
                    "Raw transaction copied (hex). It holds complete signatures only: \
                     to pass on a partly signed one, use Copy PSBT.",
                );
            }
        }));
        d.on_copy_signed(with_app!(self.me, |a| {
            let hex = a
                .review
                .as_ref()
                .and_then(|r| r.signed.as_ref())
                .map(bitcoin::consensus::encode::serialize_hex);
            if let Some(hex) = hex {
                a.review_left();
                a.copy(&hex);
            }
        }));
        let can_sign = self
            .session()
            .is_some_and(|s| !s.wallet.borrow().is_watch_only());
        d.set_can_sign(can_sign);
        let _ = d.show();
        self.review = Some(Review {
            dialog: d,
            psbt: draft.psbt.clone(),
            draft,
            session: self.active,
            signed: None,
            sending: Sending::default(),
            devices: Vec::new(),
            here_done: false,
            pending: None,
            next: None,
            view_only: false,
        });
        self.review_devices();
        if let Some(i) = self.review_other()
            && let Some(r) = &self.review
        {
            let name = self.sessions[i].wallet.borrow().name.clone();
            r.dialog.set_other_wallet(name.into());
        }
    }

    /// Opens the fee-bump dialog for `txid` of session `idx`: `mode` is
    /// "rbf", "cancel" or "cpfp".
    fn open_bump(&mut self, idx: usize, txid: &str, mode: &str) {
        let Ok(txid) = Txid::from_str(txid) else {
            return;
        };
        let mode = match mode {
            "cancel" => BumpMode::Cancel,
            "cpfp" => BumpMode::Cpfp,
            _ => BumpMode::Rbf,
        };
        if let Some(b) = self.bump.take() {
            let _ = b.dialog.hide();
        }
        let Some(s) = self.sessions.get(idx) else {
            return;
        };
        let w = s.wallet.borrow();
        let (Some(t), Some(sum)) = (w.tx(&txid), w.summary(&txid)) else {
            return;
        };
        let est = s.client.fee_estimates();
        let rate_now = w.tx_fee_rate(&txid);
        let d = BumpDialog::new().expect("dialog");
        let (heading, explain) = match mode {
            BumpMode::Rbf => (
                "Increase fee",
                "Signs a replacement with the same payments and a higher fee, taken from the change (or from more coins of the same compartment). Once it is accepted the original is dropped.",
            ),
            BumpMode::Cancel => (
                "Cancel transaction",
                "Signs a replacement that pays everything back to an address of yours, less a higher fee. It only works while the original is unconfirmed, and only if miners take the replacement first.",
            ),
            BumpMode::Cpfp => (
                "Speed up with a child (CPFP)",
                "Signs a new transaction spending your output of this one, with a fee high enough that miners gain by confirming both together. Works for payments you receive too.",
            ),
        };
        d.set_heading(heading.into());
        d.set_explain(explain.into());
        let mut fields = vec![
            field("Transaction", fmt::short(&txid.to_string())),
            field(
                "Current fee",
                match (sum.fee, rate_now) {
                    (Some(f), Some(r)) => {
                        format!("{}  ·  {r:.1} sat/vB  ·  {} vB", fmt::sats(f), sum.vsize)
                    }
                    _ => format!("unknown (paid by the sender)  ·  {} vB", sum.vsize),
                },
            ),
        ];
        if mode != BumpMode::Cpfp && !t.tx.is_explicitly_rbf() {
            fields.push(field(
                "Replaceable",
                "not signalled; most nodes accept the replacement anyway",
            ));
        }
        d.set_fields(vm(fields));
        let min = match mode {
            BumpMode::Cpfp => rate_now.map(|r| (r + 1.0).ceil()).unwrap_or(1.0),
            _ => w.min_replace_rate(&txid).unwrap_or(1.0),
        };
        d.set_min_rate(min as f32);
        d.set_fee_slow(est.slow as f32);
        d.set_fee_normal(est.normal as f32);
        d.set_fee_fast(est.fast as f32);
        d.set_rate(est.fast.max(min) as f32);
        drop(w);
        d.on_changed(with_app!(self.me, |a| a.bump_preview()));
        d.on_review(with_app!(self.me, |a| a.bump_review()));
        d.on_cancel(with_app!(self.me, |a| {
            if let Some(b) = a.bump.take() {
                let _ = b.dialog.hide();
            }
        }));
        let _ = d.show();
        self.bump = Some(Bump {
            dialog: d,
            session: idx,
            txid,
            mode,
        });
        self.bump_preview();
    }

    /// The bump dialog's draft at its current rate.
    fn bump_draft(&self) -> Option<Result<Draft, String>> {
        let b = self.bump.as_ref()?;
        let s = self.sessions.get(b.session)?;
        let w = s.wallet.borrow();
        let rate = (b.dialog.get_rate() as f64 * 10.0).round() / 10.0;
        let policy = self.policy();
        Some(
            match b.mode {
                BumpMode::Rbf => {
                    w.replace(&b.txid, gallium_core::bump::Replace::SpeedUp, rate, policy)
                }
                BumpMode::Cancel => {
                    w.replace(&b.txid, gallium_core::bump::Replace::Cancel, rate, policy)
                }
                BumpMode::Cpfp => w.cpfp(&b.txid, rate, policy),
            }
            .map_err(|e| e.to_string()),
        )
    }

    fn bump_preview(&mut self) {
        let Some(result) = self.bump_draft() else {
            return;
        };
        let Some(b) = &self.bump else { return };
        let Some(s) = self.sessions.get(b.session) else {
            return;
        };
        let unit = self.unit.get();
        match result {
            Ok(d) => {
                let w = s.wallet.borrow();
                let old_fee = w.summary(&b.txid).and_then(|s| s.fee);
                let mut rows = vec![field(
                    if b.mode == BumpMode::Cpfp {
                        "Child's fee"
                    } else {
                        "New fee"
                    },
                    format!(
                        "{}  ·  {:.1} sat/vB{}",
                        fmt::sats(d.fee),
                        d.fee_rate,
                        match (b.mode, old_fee) {
                            (BumpMode::Cpfp, _) | (_, None) => String::new(),
                            (_, Some(f)) =>
                                format!("  ·  {} more", fmt::sats(d.fee.saturating_sub(f))),
                        }
                    ),
                )];
                match b.mode {
                    BumpMode::Rbf => rows.push(field(
                        "Payments",
                        format!("unchanged: {}", fmt::amount(d.external_amount, unit)),
                    )),
                    BumpMode::Cancel => {
                        let back: u64 = d
                            .psbt
                            .unsigned_tx
                            .output
                            .iter()
                            .map(|o| o.value.to_sat())
                            .sum();
                        rows.push(field("Back to you", fmt::amount(back, unit)));
                    }
                    BumpMode::Cpfp => {
                        if let Some(t) = w.tx(&b.txid) {
                            let r = gallium_core::bump::package_rate(
                                old_fee.unwrap_or(0),
                                t.tx.vsize() as f64,
                                &d,
                            );
                            rows.push(field(
                                "Together",
                                format!(
                                    "{r:.1} sat/vB{}",
                                    if old_fee.is_none() { " or more" } else { "" }
                                ),
                            ));
                        }
                    }
                }
                let added = d.psbt.unsigned_tx.input.len()
                    - w.tx(&b.txid)
                        .map(|t| t.tx.input.len())
                        .unwrap_or(0)
                        .min(d.psbt.unsigned_tx.input.len());
                if b.mode != BumpMode::Cpfp && added > 0 {
                    rows.push(field(
                        "Adds",
                        format!(
                            "{added} more coin{} to pay the fee",
                            if added == 1 { "" } else { "s" }
                        ),
                    ));
                }
                b.dialog.set_preview(vm(rows));
                b.dialog.set_error("".into());
            }
            Err(e) => {
                b.dialog.set_preview(vm(Vec::new()));
                b.dialog.set_error(e.into());
            }
        }
    }

    fn bump_review(&mut self) {
        let Some(Ok(draft)) = self.bump_draft() else {
            self.bump_preview();
            return;
        };
        let Some(b) = self.bump.take() else { return };
        let _ = b.dialog.hide();
        if b.session != self.active {
            self.switch_to(b.session);
        }
        let label = self
            .sessions
            .get(b.session)
            .and_then(|s| s.wallet.borrow().summary(&b.txid).map(|s| s.label.clone()))
            .unwrap_or_default();
        let label = match (b.mode, label.is_empty()) {
            (BumpMode::Cancel, true) => String::new(),
            (BumpMode::Cancel, false) => format!("Cancelled: {label}"),
            (BumpMode::Cpfp, true) => String::new(),
            (BumpMode::Cpfp, false) => format!("Speeds up: {label}"),
            (BumpMode::Rbf, _) => label,
        };
        self.open_review(draft, label);
    }

    /// A cosigner's PSBT from the clipboard, reviewed and signed like one
    /// of ours; then Copy PSBT sends it back, or Broadcast if complete.
    fn open_cosign(&mut self) {
        if self.session().is_none() {
            return;
        }
        if let Some(d) = &self.cosign {
            let _ = d.show();
            return;
        }
        let d = CosignDialog::new().expect("dialog");
        d.on_load(with_app!(self.me, |a| a.cosign_load()));
        d.on_pick(with_app!(self.me, |a, i: i32| a.cosign_pick(i)));
        d.on_changed_text(with_app!(self.me, |a| a.cosign_reset()));
        d.on_review(with_app!(self.me, |a| a.cosign_review()));
        d.on_broadcast(with_app!(self.me, |a| a.cosign_broadcast(false)));
        d.on_broadcast_other(with_app!(self.me, |a| a.cosign_broadcast(true)));
        d.on_cancel(with_app!(self.me, |a| {
            if let Some(d) = a.cosign.take() {
                let _ = d.hide();
            }
        }));
        let _ = d.show();
        self.cosign = Some(d);
    }

    /// The text is another than was reviewed: nothing of that is left to
    /// broadcast.
    fn cosign_reset(&mut self) {
        self.cosign_tx = None;
        if let Some(d) = &self.cosign {
            d.set_error("".into());
            d.set_can_broadcast(false);
            d.set_failed(false);
            d.set_other_server("".into());
        }
    }

    /// Looks for transaction files at the top of the drives: the only one's
    /// text goes in the box, of several one is chosen.
    fn cosign_load(&mut self) {
        let Some(d) = self.cosign.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        let drives = setupfiles::drives();
        let (found, unreadable) = txfiles::list(&drives);
        let (names, paths): (Vec<String>, Vec<_>) = found.into_iter().unzip();
        self.cosign_files = paths;
        d.set_files(vm(Vec::new()));
        d.set_file(0);
        self.cosign_reset();
        match names.len() {
            0 => d.set_error(if drives.is_empty() {
                "No drive found: plug in the memory card or USB stick with the file.".into()
            } else if unreadable {
                "This computer does not let Gallium look at a drive: allow it in the system's privacy settings, or paste the transaction.".into()
            } else {
                "No transaction found. Its file ends in .psbt, .txn or .tx and must be at the top of the drive, not in a folder.".into()
            }),
            1 => self.cosign_pick(1),
            n => {
                let mut list: Vec<SharedString> = vec![format!("Choose one of {n} files…").into()];
                list.extend(names.into_iter().map(SharedString::from));
                d.set_files(vm(list));
            }
        }
    }

    /// Puts file `i` (from 1) of those found in the text box.
    fn cosign_pick(&mut self, i: i32) {
        let Some(path) = usize::try_from(i - 1)
            .ok()
            .and_then(|i| self.cosign_files.get(i))
        else {
            return;
        };
        let text = txfiles::text(path);
        self.cosign_reset();
        let Some(d) = &self.cosign else { return };
        match text {
            Some(t) => d.set_psbt(t.into()),
            None => {
                d.set_psbt("".into());
                d.set_error("That file cannot be read any more: is its drive still there?".into());
            }
        }
    }

    fn cosign_review(&mut self) {
        let Some(d) = self.cosign.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        let text: String = d.get_psbt().split_whitespace().collect();
        self.cosign_reset();
        let psbt = match gallium_core::device::parse_tx_text(&text) {
            Ok(p) => p,
            Err(e) => return d.set_error(e.into()),
        };
        // The open tab's wallet first, then any other open one that can
        // sign it (its tab comes forward); else it is shown only.
        let mut order: Vec<usize> = vec![self.active];
        order.extend((0..self.sessions.len()).filter(|i| *i != self.active));
        let found = order.into_iter().find_map(|i| {
            let w = self.sessions.get(i)?.wallet.borrow();
            let mut p = psbt.clone();
            w.fill_psbt(&mut p);
            w.draft_from_psbt(p.clone()).ok().map(|d| (i, p, d))
        });
        let view = found.is_none();
        let (idx, filled, draft) = match found {
            Some(f) => (f.0, f.1, Ok(f.2)),
            None => {
                let Some(s) = self.session() else { return };
                let d = s.wallet.borrow().view_psbt(psbt.clone());
                (self.active, psbt.clone(), d)
            }
        };
        let mut psbt = filled;
        self.switch_to(idx);
        let Some(s) = self.session() else { return };
        s.wallet.borrow().fill_psbt(&mut psbt);
        let signed = psbt.inputs.iter().any(|i| {
            !i.partial_sigs.is_empty()
                || i.final_script_witness.is_some()
                || i.final_script_sig.is_some()
        });
        let complete = psbt
            .inputs
            .iter()
            .all(|i| i.final_script_witness.is_some() || i.final_script_sig.is_some());
        match draft {
            Ok(draft) => {
                let _ = d.hide();
                self.cosign = None;
                self.open_review(draft, "Loaded transaction".into());
                if view && let Some(r) = &mut self.review {
                    r.view_only = true;
                }
                self.review_devices();
                // Its signatures count: complete, it can be broadcast.
                if signed {
                    self.review_add(&psbt.to_string());
                }
            }
            Err(e) if complete => {
                self.cosign_tx = Some((psbt.extract_tx_unchecked_fee_rate(), Sending::default()));
                d.set_can_broadcast(true);
                d.set_error(
                    format!("Not this wallet's: {e}. It is fully signed: Broadcast as is sends it unchanged.")
                        .into(),
                );
            }
            Err(e) => d.set_error(format!("Cannot review this here: {e}").into()),
        }
    }

    /// Sends a loaded signed transaction that is not this wallet's.
    fn cosign_broadcast(&mut self, other: bool) {
        let Some((tx, mut sending)) = self.cosign_tx.clone() else {
            return;
        };
        let Some(d) = self.cosign.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        let Some(s) = self.sessions.get_mut(self.active) else {
            return;
        };
        match sending.send(s.client.as_mut(), &tx, other) {
            Ok(txid) => {
                let _ = d.hide();
                self.cosign = None;
                self.cosign_tx = None;
                self.set_note(format!("Broadcast: {txid}"));
            }
            Err(f) => {
                self.cosign_tx = Some((tx, sending));
                d.set_error(f.text.into());
                d.set_failed(true);
                d.set_other_server(f.other.into());
            }
        }
    }

    /// Another open wallet with keys for this draft's multisig (the same
    /// policy), to sign with too.
    fn review_other(&self) -> Option<usize> {
        let r = self.review.as_ref()?;
        let w = self.sessions.get(r.session)?.wallet.borrow();
        let policies: Vec<_> = w
            .keychains()
            .iter()
            .filter_map(|k| k.policy().cloned())
            .collect();
        if policies.is_empty() {
            return None;
        }
        self.sessions.iter().enumerate().find_map(|(i, s)| {
            let o = s.wallet.borrow();
            (i != r.session
                && !o.is_watch_only()
                && o.keychains()
                    .iter()
                    .any(|k| k.policy().is_some_and(|p| policies.contains(p))))
            .then_some(i)
        })
    }

    /// The review's PSBT to a drive and back, for a device or another
    /// wallet that signs from files; once signed, the transaction.
    fn open_tx_file(&mut self) {
        if self.review.is_none() {
            return;
        }
        if self.tx_file.is_none() {
            let d = TxFileDialog::new().expect("dialog");
            d.on_refresh(with_app!(self.me, |a| a.tx_file_drives()));
            d.on_save(with_app!(self.me, |a| a.tx_file_save()));
            d.on_read(with_app!(self.me, |a| a.tx_file_read()));
            d.on_dismiss(with_app!(self.me, |a| a.close_tx_file()));
            self.tx_file = Some(d);
        }
        self.tx_file_drives();
        if let (Some(d), Some(r)) = (&self.tx_file, &self.review) {
            d.set_signed(r.signed.is_some());
            let _ = d.show();
        }
    }

    fn close_tx_file(&mut self) {
        if let Some(d) = self.tx_file.take() {
            let _ = d.hide();
        }
    }

    fn tx_file_drives(&mut self) {
        self.tx_drives = setupfiles::drives();
        let Some(d) = &self.tx_file else { return };
        d.set_drives(vm(self
            .tx_drives
            .iter()
            .map(|p| setupfiles::name(p).into())
            .collect()));
        d.set_drive(0);
        d.set_message("".into());
    }

    fn tx_file_save(&mut self) {
        let (Some(d), Some(r)) = (&self.tx_file, &self.review) else {
            return;
        };
        let Some(dir) = self.tx_drives.get(d.get_drive().max(0) as usize) else {
            return;
        };
        let saved = match &r.signed {
            Some(tx) => txfiles::save_signed(dir, tx),
            None => txfiles::save(dir, &r.psbt),
        };
        d.set_ok(saved.is_ok());
        d.set_message(match &saved {
            Ok(name) if r.signed.is_some() => format!("Saved {name}. Saving does not send it.").into(),
            Ok(name) => format!("Saved {name}. Eject the drive, sign the file on the device, then bring the drive back and read the signed file here.").into(),
            Err(e) => format!("Not saved: {e}").into(),
        });
        if saved.is_ok() {
            self.review_left();
        }
    }

    /// Adds the signatures found on any drive to the review.
    fn tx_file_read(&mut self) {
        let (Some(d), Some(r)) = (&self.tx_file, &self.review) else {
            return;
        };
        d.set_ok(false);
        if r.dialog.get_busy() {
            return d.set_message(
                "The signer is at work on this transaction: finish there first.".into(),
            );
        }
        // The card may have been put back since the list was made.
        let drives = setupfiles::drives();
        let found = txfiles::look(&drives, &r.psbt);
        let bad = bad_signatures(&found.bad);
        let Some(psbt) = found.psbt else {
            return d.set_message(if drives.is_empty() {
                "No drive found: plug in the memory card or USB stick with the signed file.".into()
            } else if !bad.is_empty() {
                bad.into()
            } else if found.unreadable {
                "This computer does not let Gallium look at a drive: allow it in the system's privacy settings, or copy the signed PSBT and paste it.".into()
            } else {
                "No file with new signatures for this transaction. It ends in .psbt or .txn and must be at the top of the drive, not in a folder.".into()
            });
        };
        self.close_tx_file();
        self.review_add(&psbt.to_string());
        if !bad.is_empty()
            && let Some(r) = self.review.as_ref().filter(|r| r.signed.is_none())
        {
            r.dialog.set_error(bad.into());
        }
    }

    /// A signed PSBT from the clipboard (another device or wallet).
    fn review_paste(&mut self) {
        let text = self
            .clipboard
            .as_mut()
            .and_then(|c| c.get_text().ok())
            .unwrap_or_default();
        self.review_add(text.trim());
    }

    /// Adds the signatures of `psbt` (base64) to the review's PSBT; once
    /// complete, checks it against the draft and offers Broadcast.
    fn review_add(&mut self, psbt: &str) {
        let Some(r) = &mut self.review else { return };
        r.dialog.set_busy(false);
        if self.sessions.get(r.session).is_none() {
            return;
        }
        let other = match bitcoin::Psbt::from_str(psbt) {
            Ok(p) => p,
            Err(e) => {
                r.dialog
                    .set_error(format!("Not a PSBT (base64): {e}").into());
                return;
            }
        };
        let mut merged = r.psbt.clone();
        let done = match gallium_core::device::merge(&mut merged, other) {
            Ok(m) => m,
            Err(gallium_core::device::DeviceError::NotSameTransaction) => {
                r.dialog
                    .set_error("This PSBT is for another transaction.".into());
                return;
            }
            Err(e) => {
                r.dialog.set_error(e.to_string().into());
                return;
            }
        };
        let complete = done.complete;
        let problem = bad_signatures(&done.bad);
        r.psbt = merged.clone();
        // A signing call that came back: on to the next signer here.
        let auto = match r.pending.take() {
            Some(None) => {
                r.here_done = true;
                true
            }
            Some(Some(_)) => true,
            None => false,
        };
        self.review_devices();
        if auto
            && !complete
            && problem.is_empty()
            && let Some(r) = &self.review
            && r.next.is_some()
        {
            r.dialog.set_error("".into());
            r.dialog.set_progress(signatures_left(&merged).into());
            self.review_sign_next();
            return;
        }
        let Some(r) = &mut self.review else { return };
        let Some(s) = self.sessions.get(r.session) else {
            return;
        };
        if !complete {
            r.dialog.set_error(problem.into());
            r.dialog.set_progress(signatures_left(&merged).into());
            return;
        }
        let signed = s.wallet.borrow().finish_signed(&r.draft, merged);
        match signed {
            Ok(tx) => {
                r.signed = Some(tx);
                r.dialog.set_error("".into());
                r.dialog.set_progress("".into());
                r.dialog.set_signed(true);
                // It was about the PSBT.
                self.close_tx_file();
            }
            Err(e) => r.dialog.set_error(format!("Signing failed: {e}").into()),
        }
    }

    /// The multisig keys on hardware wallets that have not signed the
    /// review's PSBT yet, as buttons.
    fn review_devices(&mut self) {
        let Some(r) = &mut self.review else { return };
        let Some(s) = self.sessions.get(r.session) else {
            return;
        };
        if r.view_only {
            r.devices.clear();
            r.next = None;
            r.dialog.set_devices(vm(Vec::new()));
            r.dialog.set_steps(vm(Vec::new()));
            r.dialog.set_next_step("".into());
            r.dialog.set_can_sign(false);
            r.dialog.set_other_wallet("".into());
            return;
        }
        let all = key_devices(&s.wallet.borrow());
        let left: Vec<(String, String)> = all
            .into_iter()
            .filter(|(fp, _)| unsigned_by(&r.psbt, fp))
            .collect();
        r.devices = left.iter().map(|(fp, _)| fp.clone()).collect();
        r.dialog.set_devices(vm(left
            .iter()
            .map(|(_, l)| SharedString::from(sign_button(l)))
            .collect()));
        // Multisig: every signer as a step, the first one left is next.
        let w = s.wallet.borrow();
        if !w.keychains().iter().any(|k| k.is_multisig()) {
            return;
        }
        let mut steps: Vec<(String, bool, Option<String>)> = Vec::new();
        if !w.is_watch_only() {
            steps.push((
                "Gallium Signer: the seeds in this wallet file".into(),
                r.here_done,
                None,
            ));
        }
        for (fp, label) in key_devices(&w) {
            let done = !unsigned_by(&r.psbt, &fp);
            steps.push((label.clone(), done, Some(fp)));
        }
        drop(w);
        r.next = steps
            .iter()
            .find(|(_, done, _)| !done)
            .map(|(_, _, fp)| fp.clone());
        let mut rows: Vec<SignStep> = Vec::new();
        let mut next_shown = false;
        for (label, done, fp) in &steps {
            let next = !done && !next_shown;
            next_shown |= next;
            rows.push(SignStep {
                label: match fp {
                    None => label.as_str().into(),
                    Some(_) => sign_button(label).into(),
                },
                state: if *done {
                    2
                } else if next {
                    1
                } else {
                    0
                },
            });
        }
        rows.push(SignStep {
            label: "Keys of other people or devices: copy or save the PSBT for them, then paste or read the signed one they give back"
                .into(),
            state: 3,
        });
        let next_label = match &r.next {
            Some(None) => "Sign on Gallium Signer".to_string(),
            Some(Some(fp)) => steps
                .iter()
                .find(|(_, _, f)| f.as_deref() == Some(fp.as_str()))
                .map(|(l, _, _)| sign_button(l))
                .unwrap_or_default(),
            None => String::new(),
        };
        r.dialog.set_steps(vm(rows));
        r.dialog.set_next_step(next_label.into());
    }

    /// The next signer step on this computer (the wallet's seeds, or the
    /// next device or key file).
    fn review_sign_next(&mut self) {
        let Some(next) = self.review.as_ref().and_then(|r| r.next.clone()) else {
            return;
        };
        match next {
            None => self.review_sign(),
            Some(fp) => {
                let i = self
                    .review
                    .as_ref()
                    .and_then(|r| r.devices.iter().position(|d| *d == fp));
                if let Some(i) = i {
                    self.review_sign_device(i as i32);
                }
            }
        }
    }

    /// The signer reviews the PSBT, then the hardware wallet holding the
    /// review's multisig key `i` signs it.
    fn review_sign_device(&mut self, i: i32) {
        let Some(r) = &self.review else { return };
        let Some(fp) = r.devices.get(i as usize).cloned() else {
            return;
        };
        if let Some(s) = self.sessions.get(r.session)
            && let Err(e) = s.wallet.borrow().check_change(&r.draft)
        {
            r.dialog.set_error(format!("Not signing: {e}").into());
            return;
        }
        r.dialog.set_error("".into());
        r.dialog.set_busy(true);
        let psbt = r.psbt.to_string();
        let idx = r.session;
        if let Some(r) = &mut self.review {
            r.pending = Some(Some(fp.clone()));
        }
        if !self.wallet_call(
            idx,
            move |wallet| Request::SignPsbt {
                wallet,
                psbt,
                key: Some(fp),
            },
            |file| Purpose::Psbt { file },
        ) && let Some(r) = &self.review
        {
            r.dialog.set_busy(false);
            r.dialog
                .set_error("This wallet is not saved in the signer.".into());
        }
    }

    /// Sends the PSBT to the signer, which shows its own review of it.
    fn review_sign(&mut self) {
        let Some(r) = &self.review else { return };
        if r.signed.is_some() {
            return;
        }
        let Some(s) = self.sessions.get(r.session) else {
            return;
        };
        if let Err(e) = s.wallet.borrow().check_change(&r.draft) {
            r.dialog.set_error(format!("Not signing: {e}").into());
            return;
        }
        let idx = r.session;
        self.review_sign_with(idx);
    }

    /// Asks the signer to sign the review's PSBT with the wallet of
    /// session `idx` (this one, or another holding a multisig key).
    fn review_sign_with(&mut self, idx: usize) {
        let Some(r) = &self.review else { return };
        if self
            .sessions
            .get(idx)
            .is_none_or(|s| s.wallet.borrow().is_watch_only())
        {
            r.dialog.set_error(
                "This wallet has no keys: copy or save the PSBT, sign it elsewhere, then paste or read the signed one."
                    .into(),
            );
            return;
        }
        r.dialog.set_error("".into());
        r.dialog.set_busy(true);
        let psbt = r.psbt.to_string();
        let own = idx == r.session;
        if let Some(r) = &mut self.review {
            r.pending = own.then_some(None);
        }
        if !self.wallet_call(
            idx,
            move |wallet| Request::SignPsbt {
                wallet,
                psbt,
                key: None,
            },
            |file| Purpose::Psbt { file },
        ) && let Some(r) = &self.review
        {
            r.dialog.set_busy(false);
            r.dialog
                .set_error("This wallet is not saved in the signer.".into());
        }
    }

    /// The signer's signed PSBT (from this wallet or another one holding
    /// a multisig key): its signatures are added; complete, it is checked
    /// against the draft and the dialog offers Broadcast.
    fn finish_sign(&mut self, _file: &str, psbt: &str) {
        self.review_add(psbt);
    }

    /// Sends the signed transaction and records it as our own.
    /// The review's transaction is out of the wallet's hands: if it is
    /// signed, its change addresses are used.
    fn review_left(&self) {
        if let Some(r) = self.review.as_ref().filter(|r| r.signed.is_some())
            && let Some(s) = self.sessions.get(r.session)
        {
            s.wallet.borrow_mut().hand_out_change(&r.draft);
        }
    }

    /// `other`: through the server offered after a failure.
    fn review_broadcast(&mut self, other: bool) {
        let Some(r) = &mut self.review else { return };
        let Some(tx) = r.signed.clone() else { return };
        let Some(s) = self.sessions.get_mut(r.session) else {
            return;
        };
        match r.sending.send(s.client.as_mut(), &tx, other) {
            Ok(server_txid) => {
                // Keep our own copy: nothing the server says later can
                // make the wallet forget or swap this transaction.
                let txid = tx.compute_txid();
                if server_txid != txid {
                    r.dialog.set_error(
                        format!("The server answered with a different transaction ID ({server_txid}). Not trusting it.").into(),
                    );
                }
                s.wallet.borrow_mut().hand_out_change(&r.draft);
                s.wallet.borrow_mut().record_own(
                    &tx,
                    &r.draft.prevouts,
                    gallium_chain::demo::now(),
                );
                let label = r.dialog.get_label();
                if !label.trim().is_empty() {
                    s.wallet.borrow_mut().set_tx_label(txid, label.trim());
                }
                let _ = r.dialog.hide();
                self.review = None;
                self.close_tx_file();
                self.send_clear();
                self.ui.global::<WalletUi>().set_tab(TAB_HISTORY);
            }
            Err(f) => {
                let mut text = f.text;
                if f.unsure {
                    // It may go through: its coins count as spent from now
                    // on, whatever becomes of this window.
                    let mut w = s.wallet.borrow_mut();
                    w.hand_out_change(&r.draft);
                    w.record_unsure(&tx, &r.draft.prevouts, gallium_chain::demo::now());
                    let label = r.dialog.get_label();
                    if !label.trim().is_empty() {
                        w.set_tx_label(tx.compute_txid(), label.trim());
                    }
                    text += " It is in History as “not seen”, and its coins are kept for it: to use them for something else, cancel it there.";
                    r.dialog.set_unsure(true);
                }
                r.dialog.set_error(text.into());
                r.dialog.set_failed(true);
                r.dialog.set_other_server(f.other.into());
            }
        }
    }

    // ------------------------------------------------------------ actions

    fn coins_freeze(&mut self, frozen: bool) {
        let Some(s) = self.session() else { return };
        let sel: Vec<_> = s.coins.selected.borrow().iter().copied().collect();
        let mut w = s.wallet.borrow_mut();
        for op in sel {
            w.set_frozen(op, frozen);
        }
    }

    fn coins_move(&mut self) {
        let g = self.ui.global::<WalletUi>();
        let target = self.comp_at(g.get_coins_move_to());
        let Some(s) = self.session() else { return };
        let sel: Vec<_> = s.coins.selected.borrow().iter().copied().collect();
        s.wallet.borrow_mut().set_utxos_compartment(&sel, target);
    }

    fn coins_spend(&mut self) {
        let Some(s) = self.sessions.get_mut(self.active) else {
            return;
        };
        let sel: Vec<_> = s.coins.selected.borrow().iter().copied().collect();
        let first = sel
            .first()
            .and_then(|op| s.wallet.borrow().utxo(op).map(|u| u.compartment));
        s.send_coins = sel;
        self.go_send(first);
    }

    fn go_send(&mut self, comp: Option<CompartmentId>) {
        let g = self.ui.global::<WalletUi>();
        if let Some(c) = comp {
            g.set_send_comp(self.comp_index(c));
        }
        g.set_tab(TAB_SEND);
        self.refresh_send();
    }

    fn coin_action(&mut self, key: &str, action: &str) {
        let Ok(op) = OutPoint::from_str(key) else {
            return;
        };
        let Some(s) = self.sessions.get_mut(self.active) else {
            return;
        };
        match action {
            "spend" => {
                let comp = s.wallet.borrow().utxo(&op).map(|u| u.compartment);
                s.send_coins = vec![op];
                self.go_send(comp);
            }
            "freeze" => s.wallet.borrow_mut().set_frozen(op, true),
            "unfreeze" => s.wallet.borrow_mut().set_frozen(op, false),
            _ => {}
        }
    }

    /// Shows one of wallet `idx`'s addresses on the signer: in groups,
    /// with its path and a QR code.
    /// With `on_device`, straight to the wallet's hardware wallet instead.
    fn show_on_signer(&mut self, idx: usize, address: String, on_device: bool) {
        if self.wallet_call(
            idx,
            move |wallet| Request::ShowAddress {
                wallet,
                address,
                on_device,
                key: None,
            },
            |_| Purpose::Address,
        ) {
            self.set_note(if on_device {
                "Check the address on the hardware wallet (the signer shows how)."
            } else {
                "Check the address on the signer's screen."
            });
        }
    }

    /// An address of the flow view clicked: wallet `idx`'s address `id`.
    fn show_flow_address(&mut self, idx: usize, id: i32) {
        let Some(s) = self.sessions.get(idx) else {
            return;
        };
        if id < 0 || id as usize >= s.wallet.borrow().addresses().len() {
            return;
        }
        let address = s.wallet.borrow().addr(id as usize).address.to_string();
        self.show_on_signer(idx, address, false);
    }

    fn addr_action(&mut self, id: AddrId, action: &str) {
        let Some(s) = self.sessions.get_mut(self.active) else {
            return;
        };
        let (address, comp) = {
            let w = s.wallet.borrow();
            let a = w.addr(id);
            (a.address.to_string(), a.compartment)
        };
        match action {
            "txs" => self.open_addr_txs(id),
            "sign" => self.open_message(Some(address)),
            "show" => self.show_on_signer(self.active, address, false),
            "device" => self.show_on_signer(self.active, address, true),
            k if k.starts_with("key:") => {
                let fp = k[4..]
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| hw_key_devices(&s.wallet.borrow()).get(i).cloned());
                if let Some((fp, label)) = fp {
                    let idx = self.active;
                    if self.wallet_call(
                        idx,
                        move |wallet| Request::ShowAddress {
                            wallet,
                            address,
                            on_device: true,
                            key: Some(fp),
                        },
                        |_| Purpose::Address,
                    ) {
                        self.set_note(format!("Check the address on {label}."));
                    }
                }
            }
            "export" | "export-selected" => {
                // The signer asks once for all of them and shows the keys
                // in its own window: they never come here.
                let mut from: std::collections::BTreeSet<AddrId> = if action == "export" {
                    Default::default()
                } else {
                    s.addrs.selected.borrow().clone()
                };
                if from.is_empty() {
                    from.insert(id);
                }
                let addresses: Vec<String> = {
                    let w = s.wallet.borrow();
                    from.into_iter()
                        .filter(|&a| w.can_export_key(a))
                        .map(|a| w.addr(a).address.to_string())
                        .collect()
                };
                if addresses.is_empty() {
                    self.set_note("The signer holds none of these keys.");
                } else if self.wallet_call(
                    self.active,
                    move |wallet| Request::ExportKeys { wallet, addresses },
                    |_| Purpose::Address,
                ) {
                    self.set_note("Confirm the export on the signer.");
                }
            }
            "spend" | "spend-selected" => {
                // Every spendable coin on the address (or on all selected
                // addresses), as a manual coin selection.
                let mut from: std::collections::BTreeSet<AddrId> = if action == "spend" {
                    Default::default()
                } else {
                    s.addrs.selected.borrow().clone()
                };
                if from.is_empty() {
                    from.insert(id);
                }
                let coins: Vec<OutPoint> = s
                    .wallet
                    .borrow()
                    .utxos()
                    .filter(|u| from.contains(&u.addr) && !u.frozen)
                    .map(|u| u.outpoint)
                    .collect();
                if coins.is_empty() {
                    self.set_note("No spendable coins on this address.");
                } else {
                    s.send_coins = coins;
                    self.go_send(Some(comp));
                }
            }
            "freeze" | "unfreeze" => s
                .wallet
                .borrow_mut()
                .set_address_frozen(id, action == "freeze"),
            "receive" => {
                s.recv_current = Some(id);
                let g = self.ui.global::<WalletUi>();
                g.set_recv_comp(self.comp_index(comp));
                g.set_tab(TAB_RECEIVE);
                self.refresh_receive();
            }
            _ => {}
        }
    }

    fn comp_action(&mut self, id: CompartmentId, action: &str) {
        let g = self.ui.global::<WalletUi>();
        let idx = self.comp_index(id);
        match action {
            "receive" => {
                g.set_recv_comp(idx);
                if let Some(s) = self.sessions.get_mut(self.active) {
                    s.recv_current = None;
                }
                g.set_tab(TAB_RECEIVE);
                self.refresh_receive();
            }
            "send" => self.go_send(Some(id)),
            "coins" => {
                g.set_coins_filter(idx + 1);
                g.set_tab(TAB_COINS);
                self.refresh_coins();
            }
            "history" => {
                g.set_history_filter(idx + 1);
                g.set_tab(TAB_HISTORY);
                self.refresh_history();
            }
            _ => {}
        }
    }

    // ------------------------------------------------------------ dialogs

    /// Lists the transactions that paid to or spent from address `id`,
    /// with this address's share of each.
    fn open_addr_txs(&mut self, id: AddrId) {
        let Some(s) = self.session() else { return };
        let unit = self.unit.get();
        let w = s.wallet.borrow();
        let a = w.addr(id);
        let spk = a.spk.clone();
        let mut rows = Vec::new();
        let (mut received, mut spent) = (0u64, 0u64);
        for t in w.history().iter().rev() {
            let Some(wt) = w.tx(&t.txid) else { continue };
            let inn: u64 = wt
                .tx
                .output
                .iter()
                .filter(|o| o.script_pubkey == spk)
                .map(|o| o.value.to_sat())
                .sum();
            let out: u64 = wt
                .prevouts
                .iter()
                .flatten()
                .filter(|o| o.script_pubkey == spk)
                .map(|o| o.value.to_sat())
                .sum();
            let touches = wt.tx.output.iter().any(|o| o.script_pubkey == spk)
                || wt.prevouts.iter().flatten().any(|o| o.script_pubkey == spk);
            if !touches {
                continue;
            }
            if !t.conflicted {
                received += inn;
                spent += out;
            }
            let delta = inn as i64 - out as i64;
            let (status, state) = crate::models::status(&w, t);
            let description = if !t.label.is_empty() {
                t.label.clone()
            } else {
                match (inn > 0, out > 0) {
                    (true, true) => "received and spent".into(),
                    (true, false) => "received".into(),
                    _ => "spent".into(),
                }
            };
            let (compartment, color) = (SharedString::new(), slint::Color::default());
            rows.push(crate::HistoryRow {
                txid: t.txid.to_string().into(),
                date: fmt::date(t.time).into(),
                status: status.into(),
                state,
                confirmations: if t.replaced_by.is_some() || t.conflicted {
                    SharedString::new()
                } else {
                    w.confirmations(t.height).to_string().into()
                },
                compartment,
                color,
                mixed: false,
                description: description.into(),
                icon: SharedString::new(),
                amount: fmt::plain_signed(delta, unit).into(),
                negative: delta < 0,
                balance: SharedString::new(),
                bump: 0,
            });
        }
        let n = rows.len();
        let kc = &w.keychains()[a.keychain as usize];
        let info = format!(
            "{} · {} · path {}{}",
            a.script_type.label(),
            kc.origin(),
            a.path_string(),
            if a.label.is_empty() {
                String::new()
            } else {
                format!(" · “{}”", a.label)
            }
        );
        let summary = format!(
            "{n} transaction{} · received {} · spent {} · now {}",
            if n == 1 { "" } else { "s" },
            fmt::amount(received, unit),
            fmt::amount(spent, unit),
            fmt::amount(received.saturating_sub(spent), unit)
        );
        let address = fmt::shown(a.address.to_string());
        drop(w);
        let d = self.addr_txs.get_or_insert_with(|| {
            let d = AddressTxDialog::new().expect("dialog");
            escape_hides!(d);
            d.on_open_tx(with_app!(self.me, |a, txid: SharedString| a.open_tx(txid.as_str())));
            d.on_copy(with_app!(self.me, |a, t: SharedString| a.copy(t.as_str())));
            d
        });
        d.set_window_title(format!("Transactions of {}", fmt::short(&address)).into());
        d.set_address(address.into());
        d.set_info(info.into());
        d.set_summary(summary.into());
        d.set_unit(fmt::unit_name(unit).into());
        d.set_selected(-1);
        d.set_rows(vm(rows));
        let _ = d.show();
    }

    fn open_tx(&mut self, txid: &str) {
        let Ok(txid) = Txid::from_str(txid) else {
            return;
        };
        self.tx_dialogs.retain(|d| d.window().is_visible());
        let Some(s) = self.session() else { return };
        let unit = self.unit.get();
        let w = s.wallet.borrow();
        let (Some(wtx), Some(sum), Some(flow)) = (w.tx(&txid), w.summary(&txid), w.flow(&txid))
        else {
            return;
        };
        let d = TxDialog::new().expect("dialog");
        escape_hides!(d);
        d.window().set_size(slint::LogicalSize::new(980.0, 660.0));
        let conf = w.confirmations(sum.height);
        let comps: Vec<_> = sum
            .compartments
            .iter()
            .filter_map(|c| w.compartment(*c).map(|c| c.name.clone()))
            .collect();
        d.set_txid(txid.to_string().into());
        d.set_raw(bitcoin::consensus::encode::serialize_hex(&wtx.tx).into());
        d.set_fields(vm(vec![
            field("Wallet", w.name.as_str()),
            field(
                "Status",
                match sum.height {
                    Some(h) => format!("{conf} confirmations (block {h})"),
                    None => "unconfirmed, in mempool".into(),
                },
            ),
            field("Date", fmt::date(sum.time) + " UTC"),
            field("Net amount", fmt::signed(sum.delta, unit)),
            field(
                "Fee",
                match sum.fee {
                    Some(f) => format!(
                        "{}  ·  {:.1} sat/vB  ·  {} vB",
                        fmt::sats(f),
                        f as f64 / sum.vsize as f64,
                        sum.vsize
                    ),
                    None => "unknown (paid by sender)".into(),
                },
            ),
            field(
                "Replaceable",
                if wtx.tx.is_explicitly_rbf() {
                    "yes (RBF)"
                } else {
                    "no"
                },
            ),
            field("Compartments", comps.join(", ")),
            field(
                "Origin",
                if wtx.ours {
                    "created and signed by this wallet"
                } else {
                    "reported by the server"
                },
            ),
        ]));
        d.set_mixed(sum.mixed);
        d.set_label(sum.label.as_str().into());
        let o = w.bump_options(&txid);
        d.set_bump(o.replace as i32 + 2 * o.cpfp as i32);
        let (ins, outs) = flow_cards(&w, &flow, unit);
        d.set_inputs(vm(ins));
        d.set_outputs(vm(outs));
        d.on_copy(with_app!(self.me, |a, text: SharedString| a.copy(text.as_str())));
        let session = self.active;
        d.on_show_address(with_app!(self.me, |a, id: i32| a.show_flow_address(session, id)));
        let weak_d = d.as_weak();
        d.on_save_label(with_app!(self.me, |a| {
            if let (Some(s), Some(d)) = (a.sessions.get(session), weak_d.upgrade()) {
                s.wallet
                    .borrow_mut()
                    .set_tx_label(txid, d.get_label().trim());
            }
        }));
        let weak_d = d.as_weak();
        d.on_bump_fee(with_app!(self.me, |a, mode: SharedString| {
            if let Some(d) = weak_d.upgrade() {
                let _ = d.hide();
            }
            a.open_bump(session, &txid.to_string(), mode.as_str());
        }));
        drop(w);
        d.set_window_title(format!("Transaction {}", fmt::short(&txid.to_string())).into());
        let _ = d.show();
        self.tx_dialogs.push(d);
    }

    fn open_message(&mut self, address: Option<String>) {
        if self.message.is_none() {
            let d = MessageDialog::new().expect("dialog");
            d.on_sign(with_app!(self.me, |a| a.message_sign()));
            d.on_verify(with_app!(self.me, |a| a.message_verify()));
            d.on_address_edited(with_app!(self.me, |a, t: SharedString| {
                let why = a.message_cannot_sign(&t);
                if let Some(d) = &a.message {
                    d.set_cannot_sign(why.into());
                }
            }));
            d.on_dismiss(with_app!(self.me, |a| a.close_message()));
            let me = self.me.clone();
            d.window().on_close_requested(move || {
                if let Some(a) = me.upgrade()
                    && let Ok(mut a) = a.try_borrow_mut()
                {
                    a.close_message();
                }
                slint::CloseRequestResponse::HideWindow
            });
            self.message = Some(d);
        }
        let d = self.message.as_ref().expect("just created");
        if let Some(a) = address {
            d.set_address(a.into());
            d.set_signature("".into());
            d.set_result("".into());
        }
        let why = self.message_cannot_sign(&d.get_address());
        d.set_cannot_sign(why.into());
        let _ = d.show();
    }

    /// Closes the message window and drops what was in it.
    fn close_message(&mut self) {
        self.message_no += 1;
        if let Some(d) = self.message.take() {
            d.set_address("".into());
            d.set_message("".into());
            d.set_signature("".into());
            d.set_result("".into());
            let _ = d.hide();
        }
    }

    /// Why the active wallet cannot sign a message with `address` (""
    /// when it can, or when that is for the signer to say).
    fn message_cannot_sign(&self, address: &str) -> String {
        let address = address.trim();
        let Some(s) = self.session() else {
            return String::new();
        };
        let w = s.wallet.borrow();
        let Ok(a) = Address::from_str(address)
            .map_err(|_| ())
            .and_then(|a| a.require_network(w.network()).map_err(|_| ()))
        else {
            return String::new();
        };
        let Some(info) = w.addr_by_spk(&a.script_pubkey()) else {
            return if address.is_empty() {
                String::new()
            } else {
                "Not an address of this wallet: only Verify works for it.".into()
            };
        };
        if w.keychains()[info.keychain as usize].is_multisig() {
            return "A multisig address has no single key (its coins need several signatures), so no message can be signed with it: not here, not in any wallet. Use an address of a single-key wallet to prove ownership.".into();
        }
        if info.pubkey.is_none() {
            return "This address is watched without its key: sign the message where its key is."
                .into();
        }
        String::new()
    }

    /// Asks the signer to sign: it shows the message and address first.
    fn message_sign(&mut self) {
        let Some(d) = &self.message else { return };
        let why = self.message_cannot_sign(&d.get_address());
        if !why.is_empty() {
            d.set_cannot_sign(why.into());
            return;
        }
        let address = d.get_address().trim().to_string();
        let message = d.get_message().to_string();
        d.set_signature("".into());
        d.set_result("Confirm on the signer…".into());
        d.set_ok(true);
        let no = self.message_no;
        self.wallet_call(
            self.active,
            move |wallet| Request::SignMessage {
                wallet,
                address,
                message,
            },
            move |_| Purpose::Message { no },
        );
    }

    fn message_verify(&mut self) {
        let Some(d) = &self.message else { return };
        let network = self
            .session()
            .map(|s| s.wallet.borrow().network())
            .unwrap_or(bitcoin::Network::Bitcoin);
        let res = Address::from_str(d.get_address().trim())
            .map_err(|e| e.to_string())
            .and_then(|a| a.require_network(network).map_err(|e| e.to_string()))
            .and_then(|a| {
                verify_message(
                    &a,
                    d.get_signature().as_str(),
                    d.get_message().as_str(),
                    network,
                )
                .map_err(|e| e.to_string())
            });
        let (text, ok) = match res {
            Ok(true) => (
                "Valid: signed by the key of this address.".to_string(),
                true,
            ),
            Ok(false) => ("Not valid for this address and message.".to_string(), false),
            Err(e) => (e, false),
        };
        d.set_result(text.into());
        d.set_ok(ok);
    }

    /// The signing test window for the current wallet, if a hardware
    /// wallet or a multisig's key file holds a key of it. `fresh`: the wallet was just made.
    fn open_signing_test(&mut self, fresh: bool) {
        let Some((file, name, keys, threshold)) = self.session().map(|s| {
            let w = s.wallet.borrow();
            let policy = w.keychains().iter().find_map(|k| k.policy());
            (
                s.file.clone(),
                w.name.clone(),
                device_keys(&w),
                policy.map_or(0, |p| p.threshold),
            )
        }) else {
            return;
        };
        // Of a new vault's key files alone there is nothing left to test.
        if keys.is_empty() || (fresh && keys.iter().all(|k| k.key_file)) {
            return;
        }
        if let Some((_, d)) = self.signing_test.take() {
            let _ = d.hide();
        }
        let d = SigningTestDialog::new().expect("dialog");
        d.set_wallet(name.into());
        d.set_fresh(fresh);
        d.set_threshold(threshold as i32);
        d.set_devices(keys.iter().any(|k| !k.key_file));
        d.set_bitbox(keys.iter().any(|k| k.device == "bitbox02"));
        d.set_rows(vm(keys
            .into_iter()
            .map(|k| {
                // The signer makes no vault whose key files do not sign.
                let done = fresh && k.key_file;
                TestRow {
                    device: k.name.into(),
                    key: k.fingerprint.into(),
                    state: if done { 2 } else { 0 },
                    status: if done {
                        "Tested by the signer when the vault was made.".into()
                    } else {
                        "".into()
                    },
                    key_file: k.key_file,
                    hw: hw_number(&k.device),
                }
            })
            .collect()));
        d.set_passed(d.get_rows().iter().filter(|r| r.state == 2).count() as i32);
        d.on_test(with_app!(self.me, |a, i: i32| a.run_signing_test(i as usize)));
        d.on_dismiss(with_app!(self.me, |a| {
            if let Some((_, d)) = a.signing_test.take() {
                let _ = d.hide();
            }
        }));
        let _ = d.show();
        self.signing_test = Some((file, d));
    }

    /// The Test backup window for the current multisig: a saved setup
    /// compared with it. Public keys only; the signer is not asked.
    fn open_test_backup(&mut self) {
        let Some((file, name, policy)) = self.session().and_then(|s| {
            let w = s.wallet.borrow();
            let p = w.keychains().iter().find_map(|k| k.policy().cloned())?;
            Some((s.file.clone(), w.name.clone(), p))
        }) else {
            return;
        };
        if let Some((_, d)) = self.test_backup.take() {
            let _ = d.hide();
        }
        let d = TestBackupDialog::new().expect("dialog");
        d.set_wallet(name.into());
        d.set_threshold(policy.threshold as i32);
        d.on_look(with_app!(self.me, |a| a.backup_look()));
        d.on_drive_picked(with_app!(self.me, |a| a.backup_fill_files()));
        d.on_check_file(with_app!(self.me, |a| a.backup_check_file()));
        d.on_check_text(with_app!(self.me, |a, t: SharedString| a.backup_check(&t)));
        d.on_dismiss(with_app!(self.me, |a| {
            a.backup_rx = None;
            if let Some((_, d)) = a.test_backup.take() {
                let _ = d.hide();
            }
        }));
        let _ = d.show();
        self.test_backup = Some((file, d));
        self.backup_look();
    }

    /// The wallet the window is about: its multisig and network.
    fn backup_vault(&self) -> Option<(gallium_core::multisig::Policy, bitcoin::Network)> {
        let (file, _) = self.test_backup.as_ref()?;
        let s = self.sessions.iter().find(|s| s.file == *file)?;
        let w = s.wallet.borrow();
        let p = w.keychains().iter().find_map(|k| k.policy().cloned())?;
        Some((p, w.network()))
    }

    fn backup_look(&mut self) {
        let network = self.backup_vault().map(|(_, n)| n);
        let (Some((_, d)), Some(network)) = (&self.test_backup, network) else {
            return;
        };
        d.set_result(0);
        d.set_looking(true);
        d.set_note("Looking at the drives…".into());
        let (tx, rx) = std::sync::mpsc::channel();
        self.backup_rx = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(setupfiles::look(&setupfiles::drives(), network));
        });
    }

    fn backup_found(&mut self, mut drives: Vec<SetupDrive>) {
        let Some((_, d)) = &self.test_backup else {
            return;
        };
        drives.sort_by_key(|x| x.files.is_empty());
        d.set_looking(false);
        d.set_drives(vm(drives.iter().map(|x| x.name.as_str().into()).collect()));
        d.set_drive(0);
        self.backup_drives = drives;
        self.backup_fill_files();
    }

    /// The setup files on the drive picked, and what there is to say.
    fn backup_fill_files(&mut self) {
        let Some((_, d)) = &self.test_backup else {
            return;
        };
        let drive = usize::try_from(d.get_drive())
            .ok()
            .and_then(|i| self.backup_drives.get(i));
        let files = drive.map(|x| x.files.as_slice()).unwrap_or_default();
        d.set_files(vm(files.iter().map(|f| f.label().into()).collect()));
        d.set_file(0);
        d.set_result(0);
        d.set_note(setupfiles::note(drive).into());
    }

    /// The file picked, as it was read when the drives were looked at.
    fn backup_check_file(&mut self) {
        let Some((_, d)) = &self.test_backup else {
            return;
        };
        let at = |i: i32| usize::try_from(i).ok();
        let file = at(d.get_drive())
            .and_then(|i| self.backup_drives.get(i))
            .and_then(|x| x.files.get(at(d.get_file())?));
        if let Some(p) = file.map(|f| f.vault.policy.clone()) {
            self.backup_compared(Ok(&p));
        }
    }

    fn backup_check(&mut self, text: &str) {
        let Some((_, network)) = self.backup_vault() else {
            return self.backup_compared(Err("The wallet is closed.".into()));
        };
        match gallium_core::multisig::parse_import(text, network) {
            Ok(i) => self.backup_compared(Ok(&i.policy)),
            Err(e) => self.backup_compared(Err(e.to_string())),
        }
    }

    fn backup_compared(&mut self, backup: Result<&gallium_core::multisig::Policy, String>) {
        let Some((_, d)) = &self.test_backup else {
            return;
        };
        let (result, said) = match (backup, self.backup_vault()) {
            (Err(e), _) => (3, vec![e]),
            (_, None) => (3, vec!["The wallet is closed.".to_string()]),
            (Ok(b), Some((vault, network))) => {
                let said = vault.differences(b, network);
                (if said.is_empty() { 1 } else { 2 }, said)
            }
        };
        d.set_differences(vm(said.into_iter().map(SharedString::from).collect()));
        d.set_result(result);
        if result == 1
            && let Some((file, _)) = &self.test_backup
        {
            let file = file.clone();
            self.note_check(&file, Check::Backup);
        }
    }

    fn run_signing_test(&mut self, row: usize) {
        let Some((file, d)) = &self.signing_test else {
            return;
        };
        let file = file.clone();
        let rows = d.get_rows();
        let Some(r) = rows.row_data(row) else { return };
        let Some(idx) = self.sessions.iter().position(|s| s.file == file) else {
            return self.signing_tested(&file, row, 3, "The wallet is closed.".into());
        };
        // A multisig key by its fingerprint; else the wallet's one device.
        let key = self.sessions[idx]
            .wallet
            .borrow()
            .hardware()
            .is_none()
            .then(|| r.key.to_string());
        d.set_busy(true);
        rows.set_row_data(
            row,
            TestRow {
                state: 1,
                status: "Continue on the signer…".into(),
                ..r
            },
        );
        self.wallet_call(
            idx,
            move |wallet| Request::TestSigning { wallet, key },
            move |file| Purpose::TestSigning { file, row },
        );
    }

    fn signing_tested(&mut self, file: &str, row: usize, state: i32, status: String) {
        if let Some((f, d)) = &self.signing_test
            && f == file
        {
            d.set_busy(false);
            let rows = d.get_rows();
            if let Some(r) = rows.row_data(row) {
                rows.set_row_data(
                    row,
                    TestRow {
                        state,
                        status: status.into(),
                        ..r
                    },
                );
            }
            d.set_passed(rows.iter().filter(|r| r.state == 2).count() as i32);
        }
    }

    fn open_info(&mut self) {
        if self.session().is_none() {
            return;
        }
        let d = WalletInfoDialog::new().expect("dialog");
        escape_hides!(d);
        d.set_types(vm(ScriptType::ALL
            .iter()
            .map(|t| SharedString::from(t.label()))
            .collect()));
        d.on_copy_descriptor(with_app!(self.me, |a| {
            if let Some(t) = a.info.as_ref().map(|d| d.get_descriptor().to_string()) {
                a.copy(&t);
                a.info_message("Descriptor copied.", true);
            }
        }));
        d.on_copy_keychain(with_app!(self.me, |a, i: i32| {
            let t = a
                .info
                .as_ref()
                .and_then(|d| d.get_keychains().row_data(i as usize))
                .map(|k| k.origin.to_string());
            if let Some(t) = t {
                a.copy(&t);
                a.info_message("Copied.", true);
            }
        }));
        d.on_copy_backup(with_app!(self.me, |a| {
            if let Some(t) = a.info.as_ref().map(|d| d.get_backup().to_string()) {
                a.copy(&t);
                a.info_message("Copied: public keys only.", true);
            }
        }));
        d.on_show_seed(with_app!(self.me, |a| {
            if a.wallet_call(
                a.active,
                move |wallet| Request::ShowSeed { wallet },
                |_| Purpose::Seed,
            ) {
                a.info_message("The seed words are on the signer's screen.", true);
            }
        }));
        d.on_signing_test(with_app!(self.me, |a| a.open_signing_test(false)));
        d.on_test_backup(with_app!(self.me, |a| a.open_test_backup()));
        d.on_add_standard(with_app!(self.me, |a| a.info_add(false)));
        d.on_add_custom(with_app!(self.me, |a| a.info_add(true)));
        d.on_refresh_drives(with_app!(self.me, |a| a.info_drives()));
        d.on_save_setup(with_app!(self.me, |a| a.info_save_setup()));
        let _ = d.show();
        self.info = Some(d);
        self.refresh_info();
        self.info_drives();
    }

    /// The drives to save a setup file to: mounted ones but the
    /// system's own disk.
    fn info_drives(&mut self) {
        self.info_drives = setupfiles::drives();
        if let Some(d) = &self.info {
            d.set_drives(vm(self
                .info_drives
                .iter()
                .map(|p| {
                    p.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| p.display().to_string())
                        .into()
                })
                .collect()));
            d.set_drive(0);
        }
    }

    /// Writes the wallet's multisig setup file to the chosen drive.
    fn info_save_setup(&mut self) {
        let Some(d) = &self.info else { return };
        let Some(dir) = self.info_drives.get(d.get_drive().max(0) as usize).cloned() else {
            return self.info_message("Choose a drive first.", false);
        };
        let Some((name, policy)) = self.session().and_then(|s| {
            let w = s.wallet.borrow();
            let p = w.keychains().iter().find_map(|k| k.policy().cloned())?;
            Some((w.name.clone(), p))
        }) else {
            return self.info_message("This wallet is not a multisig.", false);
        };
        let (text, ok) = saved_setup(setupfiles::save(&dir, &name, &policy));
        self.info_message(&text, ok);
    }

    /// The drives the wizard can save the vault's setup file to.
    fn setup_look(&mut self) {
        self.setup_drives = setupfiles::drives();
        if let Some(d) = &self.wizard {
            d.set_setup_drives(vm(self
                .setup_drives
                .iter()
                .map(|p| setupfiles::name(p).into())
                .collect()));
            d.set_setup_drive(0);
        }
    }

    /// The same file for the vault the wizard is about to make.
    fn setup_save(&mut self) {
        let Some(d) = &self.wizard else { return };
        let dir = usize::try_from(d.get_setup_drive())
            .ok()
            .and_then(|i| self.setup_drives.get(i));
        let (text, ok) = match (dir, self.ms_policy(d)) {
            (None, _) => ("Choose a drive first.".into(), false),
            (_, Err(e)) => (e, false),
            (Some(dir), Ok(p)) => saved_setup(setupfiles::save(dir, d.get_name().trim(), &p)),
        };
        self.setup_kept(&text, if ok { 2 } else { 0 });
    }

    /// What came of saving or copying the vault's setup, said beside it.
    /// `kept`: 1 copied, 2 saved, 0 it failed.
    fn setup_kept(&self, text: &str, kept: i32) {
        let Some(d) = &self.wizard else { return };
        d.set_setup_note(text.into());
        d.set_setup_ok(kept > 0);
        // A copy after saving does not undo it.
        d.set_setup_kept(d.get_setup_kept().max(kept));
    }

    fn refresh_info(&self) {
        let (Some(d), Some(s)) = (&self.info, self.session()) else {
            return;
        };
        let w = s.wallet.borrow();
        let device_kind: String;
        d.set_window_title(format!("Wallet information — {}", w.name).into());
        d.set_fields(vm(vec![
            field("Name", w.name.clone()),
            field("Network", w.chain.name()),
            field(
                "Kind",
                if w.demo {
                    "demo · BIP39 seed + imported keys"
                } else if w.keychains().iter().any(|k| k.is_multisig()) {
                    let devices: Vec<String> =
                        key_devices(&w).into_iter().map(|(_, l)| l).collect();
                    device_kind = match (w.is_watch_only(), devices.is_empty()) {
                        (true, true) => "multisig · every key elsewhere".into(),
                        (false, true) => "multisig · some keys on the signer".into(),
                        (true, false) => format!("multisig · keys on {}", devices.join(", ")),
                        (false, false) => {
                            format!("multisig · keys on the signer and {}", devices.join(", "))
                        }
                    };
                    &device_kind
                } else if w.key_file().is_some() {
                    "seed · in a key file of its own"
                } else if let Some(dev) = w.hardware() {
                    device_kind = format!(
                        "hardware wallet · signs on {}",
                        gallium_core::types::device_name(dev)
                    );
                    &device_kind
                } else if w.is_watch_only() {
                    "watch-only · no keys"
                } else if w.has_seed() {
                    "seed"
                } else {
                    "private keys"
                },
            ),
            field(
                "File",
                if s.file.is_empty() {
                    "(not saved)".to_string()
                } else {
                    s.file.clone()
                },
            ),
            field(
                "Password",
                if s.encrypted {
                    "set: asked for when the wallet is opened"
                } else {
                    "none: anyone with the file can spend (Wallet → Password…)"
                },
            ),
        ]));
        d.set_details(vm(vec![
            field("Server", s.client.description()),
            field(
                "Encryption",
                if s.encrypted {
                    "Argon2id (256 MiB, 3 passes) + XChaCha20-Poly1305"
                } else {
                    "none"
                },
            ),
            field(
                "Keys",
                "only in Gallium Signer, which opens and saves the file; \
                 this app never sees them (unlocked there until the wallet is closed)",
            ),
            field("Gap limit", w.gap_limit.to_string()),
            field("Auto-freeze below", fmt::sats(w.dust_threshold.to_sat())),
        ]));
        d.set_keychains(vm(w
            .keychains()
            .iter()
            .map(|k| {
                let derived = if k.is_account() {
                    format!(
                        "{} receive / {} change addresses derived",
                        k.derived[0], k.derived[1]
                    )
                } else {
                    String::new()
                };
                match k.policy() {
                    // The descriptor is the multisig's backup.
                    Some(p) => KeychainInfo {
                        name: k.name.as_str().into(),
                        origin: p.descriptor().into(),
                        detail: format!("{derived} · keep the descriptor with the seeds").into(),
                    },
                    None => {
                        use gallium_core::keys::KeychainKind as K;
                        let origin = match &k.kind {
                            K::Account {
                                xpub,
                                path,
                                master_fingerprint,
                                ..
                            } => gallium_core::multisig::MultiKey {
                                fingerprint: *master_fingerprint,
                                path: path.clone(),
                                xpub: *xpub,
                            }
                            .expr(),
                            K::Imported { pubkey, .. } => pubkey.to_string(),
                            K::Watched { address } => fmt::shown(address.to_string()),
                            K::Multisig(_) => k.origin(),
                            K::ElectrumOld { mpk } => {
                                format!("legacy Electrum 1.x master public key {}", mpk.to_hex())
                            }
                        };
                        let detail = match &k.kind {
                            K::Imported { .. } => "public key".to_string(),
                            K::ElectrumOld { .. } => format!(
                                "{derived} · legacy: an old Electrum seed (1.x), uncompressed keys, not BIP32"
                            ),
                            K::Watched { .. } => "watched address: no key".to_string(),
                            _ => derived,
                        };
                        KeychainInfo {
                            name: k.name.as_str().into(),
                            origin: origin.into(),
                            detail: detail.into(),
                        }
                    }
                }
            })
            .collect()));
        d.set_has_seed(w.has_seed());
        let multisig = w.keychains().iter().any(|k| k.is_multisig());
        d.set_can_add(!multisig && (w.has_seed() || w.key_file().is_some()));
        d.set_checks(vm(check_rows(&w)));
        let backup = w.checked(Check::Backup);
        d.set_backup_matched(backup.is_some());
        d.set_backup_note(
            match backup {
                Some(t) => format!(
                    "Compared with this vault on {}: the same.",
                    fmt::full_day(t)
                ),
                None => "Not compared with this vault yet.".into(),
            }
            .into(),
        );
        d.set_backup(fmt::shown(gallium_core::backup::backup_text(&w)).into());
        d.set_restore(restore_text(&gallium_core::restore::of_wallet(&w)).into());
        d.set_descriptor(
            w.keychains()
                .iter()
                .filter_map(|k| k.policy().map(|p| p.descriptor()))
                .collect::<Vec<_>>()
                .join("\n")
                .into(),
        );
    }

    /// Asks the signer for a new account's xpub.
    fn info_add(&mut self, custom: bool) {
        let Some(d) = &self.info else { return };
        let t = ScriptType::ALL[d.get_acct_type().clamp(0, 3) as usize];
        let path = custom.then(|| d.get_custom_path().trim().to_string());
        if let Some(typed) = &path {
            let asked = (typed.clone(), d.get_acct_type());
            let chain = self.session().map(|s| s.wallet.borrow().chain);
            let problem = match gallium_core::path::parse(typed) {
                _ if typed.is_empty() => Some("Type a path first.".to_string()),
                Err(e) => Some(format!("{}.", capital(&e))),
                Ok((_, p)) => {
                    let c = chain.map(|c| gallium_core::path::cautions(&p, t, c));
                    let c = c.unwrap_or_default().join(" ");
                    let first = !c.is_empty() && self.info_asked.as_ref() != Some(&asked);
                    self.info_asked = Some(asked);
                    first.then(|| {
                        format!("{c} If the coins are there all the same, add it once more.")
                    })
                }
            };
            if let Some(p) = problem {
                self.info_message(&p, false);
                return;
            }
        }
        let account = d.get_acct_number().max(0) as u32;
        self.wallet_call(
            self.active,
            move |wallet| Request::AddAccount {
                wallet,
                script_type: t.short().into(),
                account,
                path,
            },
            |file| Purpose::Account { file },
        );
    }

    fn open_import(&mut self) {
        let Some(s) = self.session() else { return };
        let d = ImportKeysDialog::new().expect("dialog");
        d.set_compartments(vm(s
            .wallet
            .borrow()
            .compartments()
            .iter()
            .map(|c| SharedString::from(c.name.as_str()))
            .collect()));
        d.on_import(with_app!(self.me, |a| a.import_keys()));
        let weak = d.as_weak();
        d.on_dismiss(move || {
            if let Some(d) = weak.upgrade() {
                let _ = d.hide();
            }
        });
        let _ = d.show();
        self.import = Some(d);
    }

    /// Sends the keys to the signer, which asks to confirm and keeps them.
    fn import_keys(&mut self) {
        let Some(d) = &self.import else { return };
        let compartment = self.comp_at(d.get_compartment());
        let mut types = Vec::new();
        for (on, t) in [
            (d.get_legacy(), ScriptType::P2pkh),
            (d.get_nested(), ScriptType::P2shP2wpkh),
            (d.get_segwit(), ScriptType::P2wpkh),
            (d.get_taproot(), ScriptType::P2tr),
        ] {
            if on {
                types.push(t);
            }
        }
        // Empty: the signer asks for the keys on its own screen.
        let keys: Vec<String> = Vec::new();
        d.set_message("Paste the keys on the signer…".into());
        d.set_ok(true);
        let script_types = types.iter().map(|t| t.short().to_string()).collect();
        self.wallet_call(
            self.active,
            move |wallet| Request::ImportKeys {
                wallet,
                keys,
                script_types,
            },
            |file| Purpose::Import {
                file,
                types,
                compartment,
            },
        );
    }

    // ------------------------------------------------------------ watch-only

    /// New wallet / Import wallet: one wizard, `importing` picks the first
    /// page (sources as in wizards.slint: 0 new seed, 1 seed words, 2
    /// hardware, 3 private keys, 4 watch-only, 5 brain wallet).
    fn open_wizard(&mut self, importing: bool) {
        self.close_wizard();
        self.ms_threshold_auto = true;
        let d = WalletWizard::new().expect("dialog");
        d.set_importing(importing);
        let names: Vec<SharedString> = self
            .sessions
            .iter()
            .map(|s| s.wallet.borrow().name.as_str().into())
            .collect();
        d.set_wallets(ModelRc::new(VecModel::from(names)));
        d.set_destination(self.active.min(self.sessions.len().saturating_sub(1)) as i32);
        d.set_xpub_types(ModelRc::new(VecModel::from(
            ScriptType::ALL
                .iter()
                .map(|t| SharedString::from(t.label()))
                .collect::<Vec<_>>(),
        )));
        d.on_check_seed(with_app!(self.me, |a| a.wizard_seed(true)));
        d.on_scan_device(with_app!(self.me, |a| a.wizard_scan_device(None, Vec::new())));
        d.on_scan_file(with_app!(self.me, |a| a.wizard_scan_file()));
        d.on_scan_trezor(with_app!(self.me, |a, air: bool| a.wizard_scan_device(
            Some(if air { Via::Bluetooth } else { Via::Usb }),
            Vec::new()
        )));
        d.set_bluetooth(gallium_pipe::radio::HERE);
        d.set_untested(vm((0..=MS_DEVICES.len() as i32)
            .map(|i| wizard_device(i).is_some_and(gallium_core::types::untested))
            .collect()));
        d.on_make_seed(with_app!(self.me, |a| a.wizard_seed(false)));
        d.on_enter_keys(with_app!(self.me, |a| a.wizard_enter_keys()));
        d.on_sweep_rate_changed(with_app!(self.me, |a| a.sweep_quote()));
        d.on_sweep_preset(with_app!(self.me, |a, i: i32| a.sweep_preset(i)));
        d.on_sweep_send(with_app!(self.me, |a, other: bool| a.sweep_send(other)));
        d.on_sweep_copy(with_app!(self.me, |a| {
            if let Some((tx, ..)) = &a.sweep_tx {
                let hex = bitcoin::consensus::encode::serialize_hex(tx);
                a.copy(&hex);
            }
        }));
        d.on_read_satscard(with_app!(self.me, |a| a.wizard_read_satscard()));
        d.on_satscard_copy(with_app!(self.me, |a, t: SharedString| a.copy(t.as_str())));
        d.on_satscard_keys(with_app!(self.me, |a, unseal: bool| a.wizard_satscard_keys(unseal)));
        d.on_read_more_accounts(with_app!(self.me, |a| a.read_more_accounts(true)));
        d.on_toggle_account(with_app!(self.me, |a, i: i32| a.toggle_found(i)));
        d.on_path_edited(with_app!(self.me, |a| a.path_edited()));
        d.on_ms_changed(with_app!(self.me, |a| a.ms_changed()));
        d.on_ms_add_seed(with_app!(self.me, |a, s: i32, own: bool| a.ms_add_seed(s, own)));
        d.on_ms_add_device(with_app!(self.me, |a, v: i32, card: bool| a.ms_add_device(v, card)));
        d.on_ms_add_file(with_app!(self.me, |a, v: i32| a.ms_add_file(v)));
        d.on_ms_add_key(with_app!(self.me, |a, t: SharedString| a.ms_add_key(&t)));
        d.on_ms_check_key(with_app!(self.me, |a, t: SharedString| a.ms_check_key(&t)));
        d.on_ms_total_set(with_app!(self.me, |a| a.ms_refresh()));
        d.on_ms_add_wallet(with_app!(self.me, |a, v: i32| a.ms_add_wallet(v)));
        d.on_ms_place(with_app!(self.me, |a, i: i32, v: i32| a.ms_place(i, v)));
        d.on_ms_paste_clipboard(with_app!(self.me, |a| {
            let text = a
                .clipboard
                .as_mut()
                .and_then(|c| c.get_text().ok())
                .unwrap_or_default();
            a.ms_paste(&text);
        }));
        d.on_ms_look(with_app!(self.me, |a| a.ms_look()));
        d.on_ms_drive_picked(with_app!(self.me, |a| a.ms_fill_files()));
        d.on_ms_use_file(with_app!(self.me, |a| a.ms_use_file()));
        d.on_ms_threshold_set(with_app!(self.me, |a| a.ms_threshold_auto = false));
        d.on_ms_remove(with_app!(self.me, |a, i: i32| a.ms_remove(i)));
        d.on_ms_copy(with_app!(self.me, |a, i: i32| {
            if let Some(k) = a.ms.get(i as usize).and_then(|r| r.key.clone()) {
                a.copy(&k);
                if let Some(d) = &a.wizard {
                    d.set_ok(true);
                    d.set_message(
                        "Key copied: send it to whoever sets up the vault (public, but keep it private)."
                            .into(),
                    );
                }
            }
        }));
        d.on_ms_text(with_app!(self.me, |a, i: i32, t: SharedString| a.ms_text(i, &t)));
        d.on_ms_seed(with_app!(self.me, |a, i: i32| a.ms_seed(i)));
        d.on_ms_from_card(with_app!(self.me, |a, i: i32| a.ms_from_card(i)));
        d.on_ms_device(with_app!(self.me, |a, i: i32, v: i32| a.ms_device(i, v)));
        d.on_ms_own_file(with_app!(self.me, |a, i: i32, v: bool| a.ms_own_file(i, v)));
        d.on_ms_file(with_app!(self.me, |a, i: i32, v: i32| a.ms_file(i, v)));
        d.on_refresh_key_files(with_app!(self.me, |a| {
            a.list_key_files();
            a.ms_list_wallets();
        }));
        d.on_ms_paste(with_app!(self.me, |a, t: SharedString| a.ms_paste(&t)));
        d.on_copy_descriptor(with_app!(self.me, |a| {
            if let Some(t) = a.wizard.as_ref().map(|d| d.get_ms_descriptor().to_string())
                && !t.is_empty()
            {
                a.copy(&t);
                a.set_note("Descriptor copied.");
                a.setup_kept(
                    "Paste it somewhere you will keep it: the clipboard forgets.",
                    1,
                );
            }
        }));
        d.on_setup_look(with_app!(self.me, |a| a.setup_look()));
        d.on_setup_save(with_app!(self.me, |a| a.setup_save()));
        d.on_finish(with_app!(self.me, |a| a.wizard_finish()));
        d.on_dismiss(with_app!(self.me, |a| a.close_wizard()));
        let me = self.me.clone();
        d.window().on_close_requested(move || {
            if let Some(a) = me.upgrade()
                && let Ok(mut a) = a.try_borrow_mut()
            {
                a.close_wizard();
            }
            slint::CloseRequestResponse::HideWindow
        });
        let _ = d.show();
        self.wizard = Some(d);
        self.ms_changed();
        self.list_key_files();
        self.ms_list_wallets();
    }

    /// Asks the signer which key files it finds now.
    fn list_key_files(&mut self) {
        self.signer.call(Request::ListKeyFiles, Purpose::KeyFiles);
    }

    /// The key files on the wizard's network, in the order shown.
    fn wizard_key_files(&self, d: &WalletWizard) -> Vec<gallium_pipe::KeyFileInfo> {
        let chain = Self::wizard_chain(d);
        self.key_files
            .iter()
            .filter(|k| k.network.eq_ignore_ascii_case(chain.name()))
            .cloned()
            .collect()
    }

    fn fill_key_files(&mut self) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        let files = self.wizard_key_files(&d);
        d.set_key_files(vm(files
            .iter()
            .map(|k| {
                // A multisig's key files are named "<vault> [fingerprint]".
                let fp = format!("[{}]", k.fingerprint);
                let name = if k.label.contains(&fp) {
                    k.label.clone()
                } else {
                    format!("{} {fp}", k.label)
                };
                SharedString::from(format!("{name} · {}", k.place))
            })
            .collect()));
        if d.get_key_file() >= files.len() as i32 {
            d.set_key_file(0);
        }
        self.ms_refresh();
    }

    fn forget_seed(&mut self, seed: SeedId) {
        self.signer
            .call(Request::ForgetSeed { seed }, Purpose::Ignore);
    }

    /// Wallet → Sweep…: the import wizard offering only what can be
    /// swept (private keys, a SATSCARD, a brain wallet), to the active
    /// wallet.
    fn open_sweep(&mut self) {
        if self.session().is_none() {
            return;
        }
        self.open_wizard(true);
        if let Some(d) = &self.wizard {
            d.set_sweep_only(true);
            d.set_choice(0);
            d.set_position(0);
        }
    }

    /// Hides the wizard; the signer forgets what it kept for it.
    fn close_wizard(&mut self) {
        if let Some(d) = self.wizard.take() {
            let _ = d.hide();
        }
        if let Some((seed, _)) = self.wiz_seed.take() {
            self.forget_seed(seed);
        }
        for r in std::mem::take(&mut self.ms) {
            if let Some(seed) = r.seed {
                self.forget_seed(seed);
            }
        }
        self.ms_drives.clear();
        self.ms_look_rx = None;
        self.found.clear();
        self.found_rows.clear();
        self.lookup_rx = None;
        self.sweep_rx = None;
        self.sweep_coins.clear();
        self.sweep = None;
        self.sweep_tx = None;
        self.satscard = None;
        self.satscard_rx = None;
    }

    fn wizard_chain(d: &WalletWizard) -> Chain {
        Chain::ALL[d.get_network().clamp(0, 2) as usize]
    }

    /// Drops what the wizard's single seed or keys left behind (a new
    /// request replaces them).
    fn wizard_reset_seed(&mut self) {
        if let Some((seed, _)) = self.wiz_seed.take() {
            self.forget_seed(seed);
        }
        self.wiz_electrum = false;
        if let Some(d) = &self.wizard {
            d.set_electrum_seed(false);
            d.set_more_accounts(false);
            d.set_device_passphrase(0);
        }
        self.found.clear();
        self.lookup_rx = None;
        self.sweep_rx = None;
        self.sweep_coins.clear();
        self.sweep_forget_tx();
        self.refresh_found();
    }

    /// Seed words (or Shamir shares) typed on the signer (`typed`), or a
    /// new seed made there. The signer keeps it and answers with public
    /// keys only.
    fn wizard_seed(&mut self, typed: bool) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        let chain = Self::wizard_chain(&d);
        let passphrase = d.get_passphrase();
        let network = chain.name().to_string();
        let req = if typed && d.get_source() == 1 && d.get_seed_format() == 2 {
            let files = self.wizard_key_files(&d);
            let Some(k) = files.get(d.get_key_file().max(0) as usize) else {
                d.set_seed_ok(false);
                d.set_seed_status("No key file picked: go back a step.".into());
                return;
            };
            Request::OpenKeyFile {
                id: k.id.clone(),
                network,
            }
        } else if typed && d.get_seed_format() == 1 {
            Request::EnterShares {
                words: if d.get_share_words() == 1 { 33 } else { 20 },
                passphrase,
                network,
            }
        } else if typed && d.get_seed_format() == 3 {
            Request::EnterSeed {
                // The last two: 32 or 64 hex digits, as many as 12 or 24
                // words hold.
                words: [12, 13, 24, 25, 12, 24][d.get_electrum_words().clamp(0, 5) as usize],
                passphrase: passphrase && !d.get_electrum_hex(),
                network,
                electrum: true,
                hex: d.get_electrum_hex(),
            }
        } else if typed {
            Request::EnterSeed {
                words: [12, 15, 18, 21, 24][d.get_words().clamp(0, 4) as usize],
                passphrase,
                network,
                electrum: false,
                hex: false,
            }
        } else {
            Request::NewSeed {
                words: if d.get_new_words() == 1 { 24 } else { 12 },
                passphrase,
                network,
                // Electrum's seed types: segwit (Native SegWit) or
                // standard (Legacy); the page allows no other kind.
                electrum: (d.get_new_format() == 1).then(|| {
                    if d.get_kind() == 3 {
                        "standard"
                    } else {
                        "segwit"
                    }
                    .to_string()
                }),
            }
        };
        self.wizard_reset_seed();
        d.set_seed_busy(true);
        d.set_seed_ok(false);
        d.set_seed_status("".into());
        self.signer.call(req, Purpose::WizardSeed { typed, chain });
    }

    /// A hardware wallet's accounts, read by the signer (Passport: its
    /// animated QR export, with the signer's camera; BitBox02: over USB).
    /// Kept on the signer and looked up like a typed seed's. `via`: how a
    /// Trezor is connected.
    /// `exports`: the device's export files, in place of the device.
    fn wizard_scan_device(&mut self, via: Option<Via>, exports: Vec<String>) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        let Some(device) = wizard_device(d.get_device()) else {
            return;
        };
        let chain = Self::wizard_chain(&d);
        self.wizard_reset_seed();
        self.wiz_via = via;
        self.wiz_files = !exports.is_empty();
        d.set_seed_busy(true);
        d.set_seed_ok(false);
        d.set_seed_status("".into());
        self.signer.call(
            Request::DeviceAccounts {
                device: device.into(),
                network: chain.name().into(),
                exports,
                via,
            },
            Purpose::WizardSeed { typed: true, chain },
        );
    }

    /// A Coldcard's accounts from the export file on its memory card.
    fn wizard_scan_file(&mut self) {
        match setupfiles::coldcard_exports(&setupfiles::drives()) {
            Ok(files) => self.wizard_scan_device(None, files),
            Err(e) => {
                // Nothing read before is left to go on with.
                self.wizard_reset_seed();
                if let Some(d) = &self.wizard {
                    d.set_seed_ok(false);
                    d.set_seed_status(e.into());
                }
            }
        }
    }

    /// Private keys, or a brain wallet's phrase, on the signer.
    fn wizard_enter_keys(&mut self) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        let brain = d.get_source() == 5;
        let sweep = d.get_sweeping();
        // A sweep looks on the destination wallet's network.
        let chain = if sweep {
            let Some(s) = self.sessions.get(d.get_destination().max(0) as usize) else {
                d.set_seed_status("Open the wallet to sweep to first.".into());
                return;
            };
            let chain = s.wallet.borrow().chain;
            if let Some(i) = Chain::ALL.iter().position(|c| *c == chain) {
                d.set_network(i as i32);
            }
            chain
        } else {
            Self::wizard_chain(&d)
        };
        let network = chain.name().to_string();
        let req = if brain {
            Request::EnterBrain { network }
        } else {
            Request::EnterKeys { network }
        };
        self.wizard_reset_seed();
        d.set_seed_busy(true);
        d.set_seed_ok(false);
        d.set_seed_status("".into());
        d.set_sweep_ready(false);
        d.set_sweep_status("".into());
        self.signer.call(
            req,
            Purpose::WizardKeys {
                brain,
                sweep,
                chain,
            },
        );
    }

    /// The sweep's destination wallet's network (the wizard follows it).
    fn sweep_chain(&self, d: &WalletWizard) -> Option<Chain> {
        let Some(s) = self.sessions.get(d.get_destination().max(0) as usize) else {
            d.set_sweep_status("Open the wallet to sweep to first.".into());
            return None;
        };
        let chain = s.wallet.borrow().chain;
        if let Some(i) = Chain::ALL.iter().position(|c| *c == chain) {
            d.set_network(i as i32);
        }
        Some(chain)
    }

    /// A SATSCARD on the reader, read by the signer (no code).
    fn wizard_read_satscard(&mut self) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        let Some(chain) = self.sweep_chain(&d) else {
            return;
        };
        self.wizard_reset_seed();
        self.satscard = None;
        self.satscard_rx = None;
        d.set_satscard_read(false);
        d.set_satscard_can_unseal(false);
        d.set_satscard_unsealed(false);
        d.set_satscard_status("".into());
        d.set_satscard_slots(vm(Vec::new()));
        d.set_seed_busy(true);
        d.set_seed_ok(false);
        d.set_sweep_ready(false);
        d.set_sweep_status("".into());
        self.signer.call(
            Request::ReadSatscard {
                network: chain.name().to_string(),
            },
            Purpose::Satscard { chain },
        );
    }

    /// The card as read: shown, its slots' coins looked up.
    fn satscard_read(&mut self, r: SatscardRead) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        d.set_seed_busy(false);
        d.set_satscard_read(true);
        d.set_satscard_can_unseal(r.can_unseal());
        d.set_satscard_unsealed(r.any_unsealed());
        d.set_satscard_status(r.status().into());
        d.set_satscard_slots(vm(r.rows(None, self.unit.get())));
        let addrs: Vec<bitcoin::Address> = r.looked_up().into_iter().map(|(_, a)| a).collect();
        if !addrs.is_empty() {
            match self.wizard_target(r.chain) {
                Ok(t) => {
                    d.set_sweep_status(
                        format!("Looking up the slots' coins on {}:{}…", t.host, t.port).into(),
                    );
                    self.satscard_rx = Some(lookup::start_balances(t, addrs));
                }
                Err(e) => d.set_sweep_status(format!("Cannot look up coins ({e}).").into()),
            }
        }
        self.satscard = Some(r);
    }

    fn satscard_found(&mut self, r: Result<Vec<u64>, String>) {
        let (Some(d), Some(card)) = (self.wizard.as_ref(), &self.satscard) else {
            return;
        };
        match r {
            Ok(amounts) => {
                d.set_satscard_slots(vm(card.rows(Some(&amounts), self.unit.get())));
                d.set_sweep_status("".into());
            }
            Err(e) => d.set_sweep_status(format!("The lookup failed: {e}").into()),
        }
    }

    /// The card's keys on the signer (unsealing its active slot first if
    /// `unseal`), then their coins found for the sweep.
    fn wizard_satscard_keys(&mut self, unseal: bool) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        let Some((card, chain)) = self.satscard.as_ref().map(|c| (c.card.clone(), c.chain)) else {
            return;
        };
        self.wizard_reset_seed();
        d.set_seed_busy(true);
        d.set_seed_ok(false);
        d.set_seed_status("".into());
        d.set_sweep_ready(false);
        d.set_sweep_status("".into());
        self.signer.call(
            Request::SatscardKeys {
                network: chain.name().to_string(),
                card,
                unseal,
            },
            Purpose::WizardKeys {
                brain: false,
                sweep: true,
                chain,
            },
        );
    }

    /// The server to look things up on for the wizard (none in demo mode).
    fn wizard_target(&self, chain: Chain) -> Result<gallium_chain::net::Target, &'static str> {
        if self.demo_mode {
            Err("demo mode")
        } else {
            self.server_target(chain)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn wizard_seed_ready(
        &mut self,
        typed: bool,
        chain: Chain,
        seed: SeedId,
        fingerprint: &str,
        passphrase: bool,
        accounts: Vec<gallium_pipe::AccountKey>,
        electrum: Option<&str>,
    ) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            // The wizard was closed meanwhile.
            self.forget_seed(seed);
            return;
        };
        self.wiz_seed = Some((seed, chain));
        let electrum = electrum.map(|t| {
            gallium_core::electrum::SeedType::parse(t)
                .map(|t| t.label().to_string())
                .unwrap_or_else(|| format!("Electrum seed ({t})"))
        });
        self.wiz_electrum = electrum.is_some();
        d.set_electrum_seed(self.wiz_electrum);
        d.set_seed_busy(false);
        d.set_seed_ok(true);
        let n = accounts.len();
        d.set_seed_status(
            if d.get_source() == 2 {
                format!(
                    "Read from {} · fingerprint {fingerprint} · {n} account{}",
                    wizard_device(d.get_device())
                        .map(gallium_core::types::device_name)
                        .unwrap_or("the device"),
                    if n == 1 { "" } else { "s" }
                )
            } else {
                format!(
                    "{}{} · fingerprint {fingerprint}{}",
                    if typed { "Checked" } else { "Made" },
                    electrum.map(|l| format!(" · {l}")).unwrap_or_default(),
                    if passphrase { " (with passphrase)" } else { "" }
                )
            }
            .into(),
        );
        if !typed {
            // A new Electrum seed's one account (nothing to look up).
            if self.wiz_electrum {
                self.found = lookup::found(accounts);
                lookup::skip_all(&mut self.found);
            }
            return;
        }
        let export = d.get_source() == 2 && (self.wiz_files || Self::exports_by_qr(&d));
        self.found = if export {
            lookup::exported(accounts)
        } else {
            lookup::found(accounts)
        };
        self.start_lookup(&d, chain);
    }

    /// Looks the wizard's `found` entries up on the server (or ticks the
    /// defaults when there is none).
    fn start_lookup(&mut self, d: &WalletWizard, chain: Chain) {
        match self.wizard_target(chain) {
            Ok(t) => {
                d.set_scanning(true);
                d.set_more_accounts(false);
                d.set_scan_status(format!("Looking up on {}:{}…", t.host, t.port).into());
                self.lookup_rx = Some(lookup::start(t, chain, self.found.clone()));
            }
            Err(e) => {
                lookup::skip_all(&mut self.found);
                d.set_scanning(false);
                d.set_scan_status(format!("Not looked up ({e}).").into());
            }
        }
        self.refresh_found();
    }

    /// Keys kept on the signer: looked up (keys), or their coins found
    /// for the sweep (brain wallet, sweep private keys).
    fn wizard_keys_ready(
        &mut self,
        brain: bool,
        sweep: bool,
        chain: Chain,
        seed: SeedId,
        keys: &[gallium_pipe::HeldKey],
    ) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            self.forget_seed(seed);
            return;
        };
        self.wiz_seed = Some((seed, chain));
        d.set_seed_busy(false);
        d.set_seed_ok(true);
        let n = keys.len();
        d.set_seed_status(
            if brain {
                "Phrase taken.".to_string()
            } else {
                format!(
                    "{n} key{} kept on the signer.",
                    if n == 1 { "" } else { "s" }
                )
            }
            .into(),
        );
        self.found = lookup::found_keys(keys);
        if !sweep {
            self.start_lookup(&d, chain);
            return;
        }
        match self.wizard_target(chain) {
            Ok(t) => {
                d.set_sweep_status(format!("Looking for coins on {}:{}…", t.host, t.port).into());
                self.sweep_rx = Some(lookup::start_coins(t, chain, self.found.clone()));
            }
            Err(e) => d.set_sweep_status(format!("Cannot look for coins ({e}).").into()),
        }
    }

    /// The coins to sweep (brain wallet, private keys), found (or not).
    fn sweep_found(&mut self, r: Result<Vec<gallium_core::sweep::SweepCoin>, String>) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        match r {
            Ok(coins) if coins.is_empty() => {
                d.set_sweep_ready(false);
                d.set_sweep_status(
                    if d.get_source() == 5 {
                        "No coins on this phrase's addresses (compressed and uncompressed, every type). A typo gives a different, empty wallet."
                    } else {
                        "No coins on these keys' addresses (every type they can have)."
                    }
                    .into(),
                );
            }
            Ok(coins) => {
                let total: u64 = coins
                    .iter()
                    .map(|c| c.parent.output[c.outpoint.vout as usize].value.to_sat())
                    .sum();
                d.set_sweep_ready(true);
                d.set_sweep_status(
                    format!(
                        "{} coin{} · {} {} (amounts checked against their transactions)",
                        coins.len(),
                        if coins.len() == 1 { "" } else { "s" },
                        fmt::plain(total, self.unit.get()),
                        fmt::unit_name(self.unit.get())
                    )
                    .into(),
                );
                self.sweep_coins = coins;
                // As a payment does: at the default fee of Settings.
                self.sweep_preset(self.settings.fee_preset as i32);
            }
            Err(e) => {
                d.set_sweep_ready(false);
                d.set_sweep_status(format!("The lookup failed: {e}").into());
            }
        }
    }

    /// A finished account lookup.
    fn lookup_done(&mut self, r: Result<Vec<lookup::Result1>, String>) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        d.set_scanning(false);
        let what = if self.found.iter().any(|f| f.single.is_some()) {
            "addresses"
        } else {
            "accounts"
        };
        let first = lookup::counts(&self.found).0 == 0;
        match r {
            Ok(results) => {
                if first {
                    lookup::apply(&mut self.found, &results);
                } else {
                    lookup::apply_more(&mut self.found, &results);
                }
                let status = match lookup::counts(&self.found) {
                    (n, 0) => format!("Looked up {n} {what}: none has history."),
                    (n, used) => format!("Looked up {n} {what}: {used} with history."),
                };
                d.set_scan_status(status.as_str().into());
                self.look_further(&d, &status);
            }
            Err(e) if first => {
                lookup::skip_all(&mut self.found);
                d.set_scan_status(
                    format!("The lookup failed: {e}. Tick the {what} yourself.").into(),
                );
            }
            Err(e) => {
                lookup::skip_all(&mut self.found);
                self.offer_more_accounts(&d);
                d.set_scan_status(further_failed(&e).into());
            }
        }
        self.refresh_found();
    }

    /// BIP44: when a type's last account has history, the next ones are
    /// looked at too. A seed's at once; a device has to be read again, when
    /// the user says so. The user can ask for more in any case.
    fn look_further(&mut self, d: &WalletWizard, status: &str) {
        if self.wiz_electrum {
            return;
        }
        if lookup::stopped(&self.found) {
            d.set_scan_status(
                format!(
                    "{status} The search stopped at account {}: there may be more.",
                    lookup::LAST - 1
                )
                .into(),
            );
        }
        self.offer_more_accounts(d);
        if lookup::missing(&self.found, false).is_empty() {
            return;
        }
        if d.get_source() != 2 {
            self.read_more_accounts(false);
            return;
        }
        let qr = Self::exports_by_qr(d);
        d.set_scan_status(
            format!(
                "{status} The last account of a type has history, so there may be more: {}.",
                if qr {
                    "export them on the device and scan again"
                } else {
                    "read the next ones too"
                }
            )
            .into(),
        );
    }

    /// Whether the wizard's accounts are a QR device's export: only the
    /// device can give more.
    fn exports_by_qr(d: &WalletWizard) -> bool {
        d.get_source() == 2
            && matches!(
                wizard_device(d.get_device()),
                Some("passport" | "keycard-shell" | "coldcard-q")
            )
    }

    /// Shows the button for the next accounts, if there can be any.
    fn offer_more_accounts(&self, d: &WalletWizard) {
        d.set_more_accounts(
            !self.wiz_electrum
                && !Self::exports_by_qr(d)
                && !lookup::missing(&self.found, true).is_empty(),
        );
    }

    /// Asks the signer for the accounts after the ones it sent: of types
    /// whose last one has history, or (`every`) of all.
    fn read_more_accounts(&mut self, every: bool) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        if self.wiz_files && d.get_source() == 2 {
            return d.set_scan_status("For more accounts, export each account number on the device to its memory card, then go back and read its files again.".into());
        }
        let asked = lookup::missing(&self.found, every);
        let Some((seed, _)) = self.wiz_seed.filter(|_| !asked.is_empty()) else {
            return;
        };
        d.set_more_accounts(false);
        d.set_scanning(true);
        d.set_scan_status("Getting the next accounts…".into());
        self.signer.call(
            Request::ReadAccounts {
                seed,
                accounts: asked.clone(),
                via: self.wiz_via.filter(|_| d.get_source() == 2),
            },
            Purpose::MoreAccounts { seed, asked, every },
        );
    }

    fn more_accounts(
        &mut self,
        seed: SeedId,
        asked: &[AccountSpec],
        every: bool,
        accounts: Vec<gallium_pipe::AccountKey>,
    ) {
        let Some((_, chain)) = self.wiz_seed.filter(|(s, _)| *s == seed) else {
            // Another seed, or the wizard was closed, meanwhile.
            return;
        };
        if !lookup::add(&mut self.found, asked, accounts, every) {
            self.more_accounts_failed(seed, "the signer sent none");
            return;
        }
        if let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) {
            self.start_lookup(&d, chain);
        }
    }

    fn more_accounts_failed(&mut self, seed: SeedId, e: &str) {
        if self.wiz_seed.is_none_or(|(s, _)| s != seed) {
            return;
        }
        if let Some(d) = &self.wizard {
            d.set_scanning(false);
            d.set_more_accounts(true);
            d.set_scan_status(further_failed(e).into());
        }
        self.refresh_found();
    }

    fn toggle_found(&mut self, row: i32) {
        if let Some(&i) = self.found_rows.get(row as usize)
            && let Some(f) = self.found.get_mut(i)
        {
            f.checked = !f.checked;
        }
        self.refresh_found();
    }

    /// The wizard's accounts list and what depends on it.
    fn refresh_found(&mut self) {
        let Some(d) = self.wizard.as_ref() else {
            return;
        };
        let chain = Self::wizard_chain(d);
        let (rows, index) = lookup::rows(&self.found, chain, self.unit.get());
        self.found_rows = index;
        d.set_found(ModelRc::new(VecModel::from(rows)));
        let other = if d.get_source() == 3 {
            String::new()
        } else {
            d.get_custom_path().to_string()
        };
        let typed = !other.trim().is_empty();
        d.set_any_account(
            (typed || self.found.iter().any(|f| f.checked)) && (!typed || d.get_path_ok()),
        );
        let other = match Self::other_type(d) {
            Some(t) if typed => format!("{} ({})", other.trim(), t.label()),
            _ => other,
        };
        d.set_accounts_summary(lookup::summary(&self.found, &other).into());
    }

    /// The accounts to create from the kept seed (sources as in
    /// wizards.slint: 0 new seed, 1 seed words).
    fn wizard_accounts(&self, d: &WalletWizard) -> Vec<AccountSpec> {
        let other = d.get_custom_path().trim().to_string();
        if self.wiz_electrum {
            // The seed's one account, at its own path.
            return self
                .found
                .iter()
                .map(|f| AccountSpec {
                    path: Some(f.key.path.clone()),
                    ..f.spec()
                })
                .collect();
        }
        if d.get_source() == 0 {
            let t = ScriptType::ALL[d.get_kind().clamp(0, 3) as usize];
            return vec![AccountSpec {
                script_type: t.short().into(),
                account: d.get_account().max(0) as u32,
                path: (!other.is_empty()).then_some(other),
            }];
        }
        let mut v: Vec<AccountSpec> = self
            .found
            .iter()
            .filter(|f| f.checked)
            .map(lookup::Found::spec)
            .collect();
        if let Some(t) = Self::other_type(d).filter(|_| !other.is_empty()) {
            v.push(AccountSpec {
                script_type: t.short().into(),
                account: 0,
                path: Some(other),
            });
        }
        v
    }

    /// The type chosen for the typed path of an existing seed.
    fn other_type(d: &WalletWizard) -> Option<ScriptType> {
        let i = usize::try_from(d.get_other_type()).ok()?.checked_sub(1)?;
        ScriptType::ALL.get(i).copied()
    }

    /// The typed path, its type or the network changed. A new seed's path
    /// must have nothing against it; for an existing seed, whose coins are
    /// where they are, it is only said, and its type is the one the path
    /// names or the user's choice.
    fn path_edited(&mut self) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        let typed = d.get_custom_path().trim().to_string();
        let new = d.get_source() == 0;
        let path = gallium_core::path::parse(&typed);
        if !new {
            if (self.other_path != typed || d.get_other_type() <= 0)
                && let Ok((_, p)) = &path
            {
                let named = gallium_core::path::script_type(p)
                    .and_then(|t| ScriptType::ALL.iter().position(|a| *a == t));
                d.set_other_type(named.map_or(0, |i| i as i32 + 1));
            }
            self.other_path = typed.clone();
        }
        let t = if new {
            Some(ScriptType::ALL[d.get_kind().clamp(0, 3) as usize])
        } else {
            Self::other_type(&d)
        };
        let (ok, note) = match (path, t) {
            _ if typed.is_empty() => (true, String::new()),
            (Err(e), _) => (false, format!("{}.", capital(&e))),
            (Ok(_), None) => (
                false,
                "This path does not say which addresses it is for: choose their type.".into(),
            ),
            (Ok((_, p)), Some(t)) => {
                let c = gallium_core::path::cautions(&p, t, Self::wizard_chain(&d));
                (!new || c.is_empty(), c.join(" "))
            }
        };
        d.set_path_ok(ok);
        d.set_path_note(note.into());
        self.refresh_found();
        // The last page says what brings the wallet back.
        if d.get_page() == 6 {
            let list = self.wizard_restore(&d);
            d.set_restore(restore_text(&list).into());
        }
    }

    /// [`gallium_core::restore`] for the wallet the wizard is about to make.
    fn wizard_restore(&self, d: &WalletWizard) -> Vec<String> {
        use gallium_core::restore::{self, Origin};
        if d.get_sweeping() {
            return Vec::new();
        }
        if d.get_multisig() {
            let keys: Vec<String> = self
                .ms
                .iter()
                .enumerate()
                .map(|(i, r)| ms_restore(i, r))
                .collect();
            return restore::multisig(d.get_threshold().max(1) as usize, &keys);
        }
        let chain = Self::wizard_chain(d);
        let passphrase = Some(d.get_passphrase());
        let words = |n: i32| {
            if n == 0 {
                "The 12 seed words"
            } else {
                "The 24 seed words"
            }
        };
        let origin = match d.get_source() {
            0 if d.get_seed_place() == 1 => Origin::KeyFile,
            0 if d.get_new_format() == 1 => Origin::Words("The Electrum seed words", passphrase),
            0 => Origin::Words(words(d.get_new_words()), passphrase),
            1 if d.get_from_key_file() || d.get_seed_place() == 1 => Origin::KeyFile,
            1 if d.get_electrum_hex() => {
                Origin::Words("The old Electrum words, or their hex form", Some(false))
            }
            1 => match d.get_seed_format() {
                1 => Origin::Words("Enough of the Shamir shares", passphrase),
                3 => Origin::Words("The Electrum seed words", passphrase),
                _ => Origin::Words("The seed words", passphrase),
            },
            2 => match wizard_device(d.get_device()) {
                Some(id) => Origin::Device(id),
                None => return Vec::new(),
            },
            3 => Origin::PrivateKeys,
            4 => Origin::Watched,
            _ => return Vec::new(),
        };
        // Keys and addresses have no accounts to look for.
        let accounts: Vec<(ScriptType, bitcoin::bip32::DerivationPath)> =
            if matches!(origin, Origin::PrivateKeys | Origin::Watched) {
                Vec::new()
            } else {
                self.wizard_accounts(d)
                    .iter()
                    .filter_map(|a| {
                        let t = ScriptType::parse(&a.script_type)?;
                        let standard =
                            format!("m/{}'/{}'/{}'", t.purpose(), chain.coin_type(), a.account);
                        let path = a.path.as_deref().unwrap_or(&standard);
                        Some((t, gallium_core::path::parse(path).ok()?.1))
                    })
                    .collect()
            };
        restore::single(&[origin], &accounts, chain.coin_type())
    }

    // ---- multisig keys

    fn ms_script(d: &WalletWizard) -> ScriptType {
        ScriptType::MULTI[d.get_ms_script().clamp(0, 1) as usize]
    }

    /// The BIP48 path for seeds on the signer, e.g. `48'/0'/0'/2'`.
    fn ms_path(d: &WalletWizard) -> String {
        let chain = Self::wizard_chain(d);
        gallium_core::multisig::bip48_path(
            chain.coin_type(),
            d.get_account().max(0) as u32,
            Self::ms_script(d),
        )
        .map(|p| p.to_string())
        .unwrap_or_default()
    }

    /// The threshold, script or account changed: the seeds' keys are read
    /// again at the new path, devices' keys marked to read again.
    fn ms_changed(&mut self) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        let path = Self::ms_path(&d);
        for (row, r) in self.ms.iter_mut().enumerate() {
            // A device's key was read at the old path: read it again.
            let want = Self::ms_device_path(&d, r.device);
            let at = |k: &str| {
                gallium_core::multisig::parse_key(k)
                    .ok()
                    .zip(want.as_ref())
                    .is_some_and(|(k, w)| k.path == *w)
            };
            if r.expected.is_some() {
                continue;
            }
            if r.source == 3 && r.key.as_deref().is_some_and(|k| !at(k)) {
                r.key = None;
                r.status = "Changed: read the key again".into();
            }
            if let (Some(seed), false) = (r.seed, r.busy) {
                r.key = None;
                r.busy = true;
                r.failed = false;
                self.signer.call(
                    Request::SeedKey {
                        seed,
                        path: path.clone(),
                    },
                    Purpose::MsKey { row, seed },
                );
            }
        }
        self.ms_refresh();
    }

    /// Where imported key `i` is: 0 elsewhere (Copy PSBT), 1 seed words on
    /// the signer, 2..=11 a hardware wallet ([`MS_DEVICES`]`[v - 2]`), 12 a
    /// key file here. A seed must give the imported key; a device is taken
    /// at the user's word and can be read to check it.
    fn ms_place(&mut self, i: i32, v: i32) {
        let Some(r) = self.ms.get_mut(i as usize) else {
            return;
        };
        let Some(expected) = r.expected.clone() else {
            return;
        };
        if r.busy {
            return;
        }
        let old = r.seed.take();
        let fp = key_fingerprint(&expected);
        let file = self
            .wizard
            .as_ref()
            .map(|d| self.wizard_key_files(d))
            .unwrap_or_default()
            .iter()
            .position(|k| k.fingerprint == fp);
        let Some(r) = self.ms.get_mut(i as usize) else {
            return;
        };
        *r = match v {
            1 => MsRow {
                source: 1,
                status: format!("Import the seed of [{fp}] to sign here"),
                ..Default::default()
            },
            KEY_FILE_PLACE => MsRow {
                source: 4,
                file: file.map_or(-1, |f| f as i32),
                status: match file {
                    Some(_) => format!("Unlock its key file [{fp}] to sign here"),
                    None => format!(
                        "No key file of [{fp}] found: put it in “Gallium Keys” on a drive, then pick this again"
                    ),
                },
                ..Default::default()
            },
            2..KEY_FILE_PLACE => MsRow::said_on(&expected, v - 2),
            _ => MsRow {
                source: 2,
                text: expected.clone(),
                key: Some(expected.clone()),
                ..Default::default()
            },
        };
        r.expected = Some(expected);
        if let Some(seed) = old {
            self.forget_seed(seed);
        }
        self.ms_refresh();
    }

    /// The path hardware wallet `device` ([`MS_DEVICES`]) gives its key at.
    fn ms_device_path(d: &WalletWizard, device: i32) -> Option<bitcoin::bip32::DerivationPath> {
        gallium_core::multisig::device_path(
            MS_DEVICES[device.clamp(0, MS_DEVICES.len() as i32 - 1) as usize],
            Self::wizard_chain(d).coin_type(),
            d.get_account().max(0) as u32,
            Self::ms_script(d),
        )
    }

    /// The path row `r`'s key is read at: an imported key's own, else the
    /// device's or the wizard's BIP48 path.
    fn ms_row_path(d: &WalletWizard, r: &MsRow) -> String {
        let own = r
            .expected
            .as_deref()
            .and_then(|k| gallium_core::multisig::parse_key(k).ok())
            .map(|k| k.path.to_string());
        match own {
            Some(p) => p,
            None if r.source == 3 => Self::ms_device_path(d, r.device)
                .map(|p| p.to_string())
                .unwrap_or_default(),
            None => Self::ms_path(d),
        }
    }

    /// Adds `row` while the vault lacks a key and none is being made or
    /// read; its position.
    fn ms_push(&mut self, row: MsRow) -> Option<i32> {
        let total = self.wizard.as_ref()?.get_ms_total().max(0) as usize;
        if self.ms.len() >= total.min(gallium_core::multisig::MAX_KEYS)
            || self.ms.iter().any(|r| r.busy)
        {
            return None;
        }
        self.ms.push(row);
        Some(self.ms.len() as i32 - 1)
    }

    /// A new seed (0) or typed seed words (1), made on the signer at once.
    fn ms_add_seed(&mut self, source: i32, own_file: bool) {
        let passphrase = self.wizard.as_ref().is_some_and(|d| d.get_passphrase());
        if let Some(i) = self.ms_push(MsRow {
            source: source.clamp(0, 1),
            own_file,
            passphrase,
            ..Default::default()
        }) {
            self.ms_seed(i);
        }
    }

    /// Hardware wallet `device` ([`MS_DEVICES`]), read at once; `card`: from
    /// its export file instead.
    fn ms_add_device(&mut self, device: i32, card: bool) {
        if let Some(i) = self.ms_push(MsRow {
            source: 3,
            device: device.clamp(0, MS_DEVICES.len() as i32 - 1),
            ..Default::default()
        }) {
            if card {
                self.ms_from_card(i);
            } else {
                self.ms_seed(i);
            }
        }
    }

    /// Key file `file` of the wizard's list, unlocked at once.
    fn ms_add_file(&mut self, file: i32) {
        if let Some(i) = self.ms_push(MsRow {
            source: 4,
            file,
            ..Default::default()
        }) {
            self.ms_seed(i);
        }
    }

    /// A cosigner's public key.
    fn ms_add_key(&mut self, text: &str) {
        if let Some(i) = self.ms_push(MsRow {
            source: 2,
            ..Default::default()
        }) {
            self.ms_text(i, text);
        }
    }

    fn ms_check_key(&mut self, text: &str) {
        let Some(d) = &self.wizard else { return };
        let error = match gallium_core::multisig::parse_key(text) {
            Err(e) if !text.trim().is_empty() => e.to_string(),
            _ => String::new(),
        };
        d.set_ms_pick_error(error.into());
    }

    /// The open wallets on the wizard's network that can give a key, in
    /// the order offered.
    fn ms_wallets(&self, d: &WalletWizard) -> Vec<(MsWallet, (i32, i32))> {
        let chain = Self::wizard_chain(d);
        self.sessions
            .iter()
            .filter_map(|s| {
                let w = s.wallet.borrow();
                let kind = ms_wallet_kind(&w).filter(|_| w.chain == chain)?;
                let fps = w
                    .keychains()
                    .iter()
                    .filter_map(|k| match &k.kind {
                        gallium_core::keys::KeychainKind::Account {
                            master_fingerprint, ..
                        } => Some(master_fingerprint.to_string()),
                        _ => None,
                    })
                    .collect();
                let wallet = MsWallet {
                    file: s.file.clone(),
                    name: w.name.clone(),
                    fps,
                };
                Some((wallet, kind))
            })
            .collect()
    }

    /// Fills the wizard's list of them.
    fn ms_list_wallets(&self) {
        let Some(d) = &self.wizard else { return };
        let names: Vec<SharedString> = self
            .ms_wallets(d)
            .into_iter()
            .map(|(w, (source, device))| match source {
                3 => format!(
                    "{} · {}",
                    w.name,
                    gallium_core::types::device_name(MS_DEVICES[device as usize])
                )
                .into(),
                4 => format!("{} · key file", w.name).into(),
                _ => w.name.into(),
            })
            .collect();
        if d.get_ms_wallet() >= names.len() as i32 {
            d.set_ms_wallet(0);
        }
        d.set_ms_wallets(vm(names));
    }

    /// Adds open wallet `v` (of the wizard's list) as a key, and asks the
    /// signer or its device for it right away.
    fn ms_add_wallet(&mut self, v: i32) {
        if self.ms.iter().any(|r| r.busy) {
            return;
        }
        let picked = self.wizard.as_ref().and_then(|d| {
            let i = usize::try_from(v).ok()?;
            self.ms_wallets(d).into_iter().nth(i)
        });
        let Some((wallet, (source, device))) = picked else {
            return;
        };
        if let Some(i) = self.ms_push(MsRow {
            source,
            device,
            wallet: Some(wallet),
            ..Default::default()
        }) {
            self.ms_seed(i);
        }
    }

    /// Asks the signer for the seed of row `row`'s wallet.
    fn ms_wallet_seed(&mut self, row: usize, chain: Chain) {
        let Some(r) = self.ms.get_mut(row) else {
            return;
        };
        let Some(w) = r.wallet.clone() else { return };
        let old = r.seed.take();
        r.key = None;
        r.busy = true;
        r.failed = false;
        r.status = String::new();
        if let Some(seed) = old {
            self.forget_seed(seed);
        }
        let asked = match self.sessions.iter().position(|s| s.file == w.file) {
            Some(i) => self.wallet_call(
                i,
                |wallet| Request::WalletSeed { wallet },
                move |_| Purpose::MsSeed { row, chain },
            ),
            None => false,
        };
        if !asked && let Some(r) = self.ms.get_mut(row) {
            r.busy = false;
            r.status = format!("Open the wallet {} again, then Use", w.name);
        }
        self.ms_refresh();
    }

    /// Removes key `i` (the signer forgets its seed). Not while a key is
    /// being made or read: answers find their row by position.
    fn ms_remove(&mut self, i: i32) {
        if self.ms.iter().any(|r| r.busy) || i < 0 || i as usize >= self.ms.len() {
            return;
        }
        let r = self.ms.remove(i as usize);
        if let Some(seed) = r.seed {
            self.forget_seed(seed);
        }
        self.ms_refresh();
    }

    /// Whether row `i`'s seed goes in a key file of its own.
    fn ms_own_file(&mut self, i: i32, v: bool) {
        if let Some(r) = self.ms.get_mut(i as usize).filter(|r| !r.busy) {
            r.own_file = v;
        }
        self.ms_refresh();
    }

    /// Row `i` uses key file `v` (of the wizard's list): unlock it again.
    fn ms_file(&mut self, i: i32, v: i32) {
        let Some(r) = self.ms.get_mut(i as usize) else {
            return;
        };
        if r.file == v || r.busy {
            return;
        }
        r.file = v;
        r.key = None;
        r.status = String::new();
        if let Some(seed) = r.seed.take() {
            self.forget_seed(seed);
        }
        self.ms_refresh();
    }

    fn ms_device(&mut self, i: i32, v: i32) {
        let Some(r) = self.ms.get_mut(i as usize) else {
            return;
        };
        if r.device == v || r.busy {
            return;
        }
        r.device = v.clamp(0, MS_DEVICES.len() as i32 - 1);
        r.key = None;
        r.status = String::new();
        self.ms_refresh();
    }

    /// The key a hardware wallet gave for row `row`, if the row still
    /// asks that device.
    fn ms_dev_key(&mut self, row: usize, device: i32, key: String) {
        let Some(r) = self
            .ms
            .get_mut(row)
            .filter(|r| r.source == 3 && r.device == device)
        else {
            return;
        };
        r.busy = false;
        let fp = key_fingerprint(&key);
        let name = gallium_core::types::device_name(MS_DEVICES[device as usize]);
        if let Some(e) = r.expected.clone()
            && !same_key(&e, &key)
        {
            // Known to be the wrong one: not taken until chosen anew.
            r.unread = false;
            r.key = None;
            r.status = format!(
                "This {name} gave another key, [{fp}]; the vault needs [{}]. Is it another device, or another passphrase?",
                key_fingerprint(&e)
            );
            r.failed = true;
            self.ms_refresh();
            return;
        }
        if let Some(w) = &r.wallet
            && !w.fps.contains(&fp)
        {
            r.status = format!(
                "This {name} is [{fp}], not the one of {}: another device or passphrase?",
                w.name
            );
            self.ms_refresh();
            return;
        }
        r.unread = false;
        r.status = if r.expected.is_some() {
            "The device gave the public key in the setup.".into()
        } else {
            "Read from the device".into()
        };
        r.key = Some(key);
        self.ms_refresh();
    }

    fn ms_text(&mut self, i: i32, t: &str) {
        let Some(r) = self.ms.get_mut(i as usize) else {
            return;
        };
        r.text = t.to_string();
        match gallium_core::multisig::parse_key(t) {
            Ok(k) => {
                r.key = Some(k.expr());
                r.status = String::new();
            }
            Err(e) => {
                r.key = None;
                r.status = if t.trim().is_empty() {
                    String::new()
                } else {
                    e.to_string()
                };
            }
        }
        self.ms_refresh();
    }

    /// Asks the signer for row `row`'s key from its hardware wallet:
    /// `exports`, the device's files, in place of the device.
    fn ms_read_device(&mut self, row: usize, chain: Chain, exports: Vec<String>) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        let Some(r) = self.ms.get_mut(row) else {
            return;
        };
        let device = r.device;
        let path = Self::ms_row_path(&d, r);
        r.key = None;
        r.busy = true;
        r.failed = false;
        r.status = String::new();
        let id = MS_DEVICES[device.clamp(0, MS_DEVICES.len() as i32 - 1) as usize];
        let req = Request::DeviceKey {
            exports,
            device: id.into(),
            network: chain.name().into(),
            path,
        };
        self.signer.call(req, Purpose::MsDevKey { row, device });
        self.ms_refresh();
    }

    /// Key `i`, a Coldcard's, from the export file on its memory card.
    fn ms_from_card(&mut self, i: i32) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        let row = i as usize;
        let Some(r) = self.ms.get_mut(row) else {
            return;
        };
        if r.busy || r.source != 3 {
            return;
        }
        match setupfiles::coldcard_exports(&setupfiles::drives()) {
            Ok(files) => self.ms_read_device(row, Self::wizard_chain(&d), files),
            Err(e) => {
                r.no_export(e);
                self.ms_refresh();
            }
        }
    }

    /// Makes or enters the seed of key `i` on the signer.
    fn ms_seed(&mut self, i: i32) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        let row = i as usize;
        let Some(r) = self.ms.get_mut(row) else {
            return;
        };
        if r.busy {
            return;
        }
        let chain = Self::wizard_chain(&d);
        if r.source == 3 {
            return self.ms_read_device(row, chain, Vec::new());
        }
        if r.wallet.is_some() {
            return self.ms_wallet_seed(row, chain);
        }
        if r.source == 4 {
            let files = self.wizard_key_files(&d);
            let Some(r) = self.ms.get_mut(row) else {
                return;
            };
            let Some(k) = usize::try_from(r.file).ok().and_then(|f| files.get(f)) else {
                r.status = "No key file picked".into();
                self.ms_refresh();
                return;
            };
            if let Some(e) = &r.expected
                && key_fingerprint(e) != k.fingerprint
            {
                r.status = format!(
                    "That key file is [{}], not the imported key [{}]",
                    k.fingerprint,
                    key_fingerprint(e)
                );
                self.ms_refresh();
                return;
            }
            let old = r.seed.take();
            r.key = None;
            r.busy = true;
            r.failed = false;
            r.status = String::new();
            let req = Request::OpenKeyFile {
                id: k.id.clone(),
                network: chain.name().into(),
            };
            if let Some(seed) = old {
                self.forget_seed(seed);
            }
            self.signer.call(req, Purpose::MsSeed { row, chain });
            self.ms_refresh();
            return;
        }
        let old = r.seed.take();
        r.key = None;
        r.busy = true;
        r.failed = false;
        r.status = String::new();
        // An imported key's seed: as ticked beside it.
        if r.expected.is_some() {
            r.passphrase = d.get_passphrase();
        }
        let (passphrase, network) = (r.passphrase, chain.name().to_string());
        let req = if r.source == 0 {
            Request::NewSeed {
                words: if d.get_new_words() == 1 { 24 } else { 12 },
                passphrase,
                network,
                electrum: None,
            }
        } else {
            Request::EnterSeed {
                words: [12, 15, 18, 21, 24][d.get_words().clamp(0, 4) as usize],
                passphrase,
                network,
                electrum: false,
                hex: false,
            }
        };
        if let Some(seed) = old {
            self.forget_seed(seed);
        }
        self.signer.call(req, Purpose::MsSeed { row, chain });
        self.ms_refresh();
    }

    fn ms_seed_ready(&mut self, row: usize, chain: Chain, seed: SeedId, fingerprint: &str) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            self.forget_seed(seed);
            return;
        };
        let Some(r) = self.ms.get_mut(row).filter(|r| r.busy && r.seed.is_none()) else {
            self.forget_seed(seed);
            return;
        };
        let _ = chain;
        r.seed = Some(seed);
        r.status = format!("[{fingerprint}] reading its key…");
        let path = Self::ms_row_path(&d, r);
        self.signer.call(
            Request::SeedKey { seed, path },
            Purpose::MsKey { row, seed },
        );
        self.ms_refresh();
    }

    fn ms_key(&mut self, row: usize, seed: SeedId, key: String) {
        let Some(r) = self.ms.get_mut(row).filter(|r| r.seed == Some(seed)) else {
            return;
        };
        r.busy = false;
        let fp = key_fingerprint(&key);
        if let Some(e) = r.expected.clone()
            && !same_key(&e, &key)
        {
            r.status = format!(
                "These words give [{fp}], not the imported key [{}]: another seed or passphrase?",
                key_fingerprint(&e)
            );
            r.seed = None;
            self.forget_seed(seed);
            self.ms_refresh();
            return;
        }
        r.status = if r.source == 4 {
            "Unlocked".to_string()
        } else {
            format!(
                "{} on the signer",
                match (r.source, &r.wallet) {
                    (0, _) => "Made",
                    (_, Some(_)) => "Ready",
                    _ => "Imported",
                }
            )
        };
        r.key = Some(key);
        self.ms_refresh();
    }

    /// Looks for multisig setup files on the drives. A look already going
    /// on is given up (it was for another network).
    fn ms_look(&mut self) {
        let Some(d) = &self.wizard else { return };
        d.set_ms_looking(true);
        d.set_ms_file_note("Looking at the drives…".into());
        let network = Self::wizard_chain(d).network();
        let (tx, rx) = std::sync::mpsc::channel();
        self.ms_look_rx = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(setupfiles::look(&setupfiles::drives(), network));
        });
    }

    fn ms_drives_found(&mut self, mut drives: Vec<SetupDrive>) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        // The drive picked before stays picked, else one with a file is.
        let old = usize::try_from(d.get_ms_drive())
            .ok()
            .and_then(|i| self.ms_drives.get(i))
            .map(|o| o.name.clone());
        drives.sort_by_key(|x| x.files.is_empty());
        let same = drives.iter().position(|x| Some(&x.name) == old.as_ref());
        let pick = same.filter(|i| !drives[*i].files.is_empty()).unwrap_or(0);
        d.set_ms_looking(false);
        d.set_ms_drives(vm(drives.iter().map(|x| x.name.as_str().into()).collect()));
        d.set_ms_drive(pick as i32);
        self.ms_drives = drives;
        self.ms_fill_files();
    }

    /// The setup files on the drive picked, and what there is to say.
    fn ms_fill_files(&mut self) {
        let Some(d) = &self.wizard else { return };
        let drive = usize::try_from(d.get_ms_drive())
            .ok()
            .and_then(|i| self.ms_drives.get(i));
        let files = drive.map(|x| x.files.as_slice()).unwrap_or_default();
        d.set_ms_setup_files(vm(files.iter().map(|f| f.label().into()).collect()));
        d.set_ms_setup_file(0);
        d.set_ms_file_note(setupfiles::note(drive).into());
    }

    fn ms_use_file(&mut self) {
        let Some(d) = &self.wizard else { return };
        let at = |i: i32| usize::try_from(i).ok();
        let file = at(d.get_ms_drive())
            .and_then(|i| self.ms_drives.get(i))
            .and_then(|x| x.files.get(at(d.get_ms_setup_file())?))
            .cloned();
        let Some(f) = file else { return };
        if let Some(n) = f.vault.name.filter(|_| d.get_name().trim().is_empty()) {
            d.set_name(n.into());
        }
        // Taken, it shows the keys; refused, the dialog says why.
        self.ms_paste(&f.vault.policy.descriptor());
    }

    /// A whole descriptor pasted: its threshold, script and keys.
    fn ms_paste(&mut self, text: &str) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        let chain = Self::wizard_chain(&d);
        if self.ms.iter().any(|r| r.busy) {
            return;
        }
        match gallium_core::multisig::parse_import(text, chain.network()) {
            Ok(gallium_core::multisig::Imported { policy: p, name }) => {
                if let Some(n) = name.filter(|_| d.get_name().trim().is_empty()) {
                    d.set_name(n.into());
                }
                for r in std::mem::take(&mut self.ms) {
                    if let Some(seed) = r.seed {
                        self.forget_seed(seed);
                    }
                }
                self.ms = p
                    .keys
                    .iter()
                    .map(|k| MsRow {
                        source: 2,
                        text: k.expr(),
                        expected: Some(k.expr()),
                        unplaced: true,
                        ..Default::default()
                    })
                    .collect();
                d.set_ms_script(if p.script_type == ScriptType::P2shP2wshMulti {
                    1
                } else {
                    0
                });
                d.set_ms_total(p.keys.len() as i32);
                d.set_keys(p.keys.len() as i32);
                d.set_threshold(p.threshold as i32);
                self.ms_threshold_auto = false;
                d.set_pasted_descriptor("".into());
                self.ms_refresh();
                // On to the keys, to say where each is.
                d.set_ms_import_error("".into());
                d.set_ms_dialog(0);
                d.set_position(2);
            }
            Err(e) => d.set_ms_import_error(format!("Import: {e}").into()),
        }
    }

    /// The policy the rows make, if complete.
    fn ms_policy(&self, d: &WalletWizard) -> Result<gallium_core::multisig::Policy, String> {
        let chain = Self::wizard_chain(d);
        let keys = self
            .ms
            .iter()
            .enumerate()
            .map(|(i, r)| {
                if r.unplaced {
                    return Err(format!(
                        "Key {}: say where it is. If you cannot sign with it here, choose “Signs elsewhere”.",
                        i + 1
                    ));
                }
                let k = r
                    .key
                    .as_deref()
                    .ok_or_else(|| match (r.expected.is_some(), r.source) {
                        (true, 1) => {
                            format!("Key {}: import its seed (or choose “Signs elsewhere”)", i + 1)
                        }
                        (true, _) => format!(
                            "Key {}: use its own device (or choose “Signs elsewhere”)",
                            i + 1
                        ),
                        (false, 3) => format!("Key {}: read it from the device", i + 1),
                        (false, 2) => format!("Key {}: paste the cosigner's public key", i + 1),
                        _ => format!("Key {}: make or import its seed", i + 1),
                    })?;
                gallium_core::multisig::parse_key(k).map_err(|e| format!("key {}: {e}", i + 1))
            })
            .collect::<Result<Vec<_>, _>>()?;
        for (i, k) in keys.iter().enumerate() {
            if let Some(j) = keys[..i]
                .iter()
                .position(|o| o.fingerprint == k.fingerprint)
            {
                return Err(format!(
                    "keys {} and {} come from the same seed or device [{}]: that is not two keys",
                    j + 1,
                    i + 1,
                    k.fingerprint
                ));
            }
        }
        let total = d.get_ms_total().max(0) as usize;
        if keys.len() != total {
            return Err(format!("{} of {total} keys added.", keys.len()));
        }
        gallium_core::multisig::Policy::new(
            d.get_threshold().max(1) as usize,
            keys,
            Self::ms_script(d),
            chain.network(),
        )
        .map_err(|e| e.to_string())
    }

    fn ms_refresh(&mut self) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        let rows: Vec<MsKey> = self
            .ms
            .iter()
            .map(|r| MsKey {
                source: r.source,
                device: r.device,
                pasted: r.expected.is_some(),
                place: r.place(),
                own_file: r.own_file,
                file: r.file,
                fp: r
                    .expected
                    .as_deref()
                    .or(r.key.as_deref())
                    .map(key_fingerprint)
                    .unwrap_or_default()
                    .into(),
                text: r.text.as_str().into(),
                status: r.status.as_str().into(),
                ok: r.key.is_some(),
                unread: r.unread,
                path: r
                    .expected
                    .as_deref()
                    .and_then(|k| gallium_core::multisig::parse_key(k).ok())
                    .map(|k| format!("m/{}", k.path))
                    .unwrap_or_default()
                    .into(),
                not_tangem: r.not_tangem(),
                busy: r.busy,
                failed: r.failed && !r.busy,
                wallet: r
                    .wallet
                    .as_ref()
                    .map(|w| w.name.as_str())
                    .unwrap_or_default()
                    .into(),
            })
            .collect();
        d.set_ms_rows(ModelRc::new(VecModel::from(rows)));
        d.set_keys(self.ms.len() as i32);
        let next = self.ms.iter().position(|r| r.key.is_none());
        d.set_ms_next(next.unwrap_or(self.ms.len()) as i32);
        d.set_ms_added(self.ms.iter().filter(|r| r.key.is_some()).count() as i32);
        // The threshold is about the keys the vault is to have.
        let n = d.get_ms_total();
        d.set_ms_progress(self.ms_progress(n).into());
        let existing = self.ms.iter().any(|r| r.expected.is_some());
        if self.ms_threshold_auto {
            // 2 of 2, 2 of 3, 3 of 4, 3 of 5, …
            d.set_threshold((n / 2 + 1).min(n).max(1));
        } else if d.get_threshold() > n.max(1) {
            d.set_threshold(n.max(1));
        }
        d.set_ms_busy(self.ms.iter().any(|r| r.busy));
        // Seeds that go in the wallet file (not in key files).
        let in_file =
            |r: &&MsRow| r.seed.is_some() && (r.source == 0 || r.source == 1) && !r.own_file;
        let seeds = self.ms.iter().filter(in_file).count();
        d.set_ms_has_seeds(seeds > 0);
        let untested: Vec<&str> = (0..)
            .zip(MS_DEVICES)
            .filter(|(i, id)| {
                gallium_core::types::untested(id)
                    && self.ms.iter().any(|r| r.source == 3 && r.device == *i)
            })
            .map(|(_, id)| gallium_core::types::device_name(id))
            .collect();
        d.set_ms_untested(untested.join(" or ").into());
        let m = d.get_threshold();
        let mut warnings = Vec::new();
        if n >= 2 && m == n {
            // An existing vault's rule is what it is: no other to suggest.
            warnings.push(SharedString::from(if existing {
                format!(
                    "{} signing keys are required. This is a {n}-of-{n} vault: make sure each key can be recovered. The setup file alone cannot authorize payments.",
                    if n == 2 { "Both".into() } else { format!("All {n}") }
                )
            } else {
                format!(
                    "Every key is required. If you permanently lose access to any signing key, you cannot spend from this vault. A {n}-of-{} vault would let you spend if one key became unavailable.",
                    n + 1
                )
            }));
        }
        if n >= 2 && m == 1 {
            warnings.push(SharedString::from(
                "Any one key can spend alone: a shared wallet, not a vault.",
            ));
        }
        if seeds > 1 {
            warnings.push(SharedString::from(format!(
                "{seeds} seeds on this signer go in one wallet file under one password: fine for trying, but for savings keep the keys on different devices, or each in a key file of its own."
            )));
        }
        let shared: Vec<String> = self
            .ms_shared_keys()
            .iter()
            .map(|n| format!("“{n}”"))
            .collect();
        if !shared.is_empty() {
            warnings.push(SharedString::from(format!(
                "{} {} a key of this vault too. Once coins are spent, others may be able to tell that they belong together. To avoid it, go back and give this vault its own number (Advanced options → Vault number): the keys are then read again.",
                shared.join(" and "),
                if shared.len() == 1 { "uses" } else { "use" }
            )));
        }
        d.set_ms_create_note(self.ms_create_note().into());
        match self.ms_policy(&d) {
            Ok(p) => {
                let here = self.ms.iter().filter(in_file).count();
                let files = self
                    .ms
                    .iter()
                    .filter(|r| r.seed.is_some() && (r.source == 4 || r.own_file))
                    .count();
                let devices = self.ms.iter().filter(|r| r.source == 3).count();
                let mut parts = Vec::new();
                if here > 0 {
                    parts.push(format!("{here} in the wallet file"));
                }
                if files > 0 {
                    parts.push(format!(
                        "{files} in key file{}",
                        if files == 1 { "" } else { "s" }
                    ));
                }
                if devices > 0 {
                    parts.push(format!("{devices} on hardware wallets"));
                }
                let elsewhere = p.keys.len().saturating_sub(here + files + devices);
                if elsewhere > 0 {
                    parts.push(format!("{elsewhere} elsewhere (Copy PSBT to sign)"));
                }
                d.set_ms_watch_only(elsewhere == p.keys.len());
                d.set_ms_ready(true);
                // Another vault than the one saved or copied: not kept yet.
                let descriptor = p.descriptor();
                if d.get_ms_descriptor() != descriptor.as_str() {
                    d.set_setup_kept(0);
                    d.set_setup_note("".into());
                }
                d.set_ms_descriptor(descriptor.into());
                d.set_ms_status(format!("Keys: {}", parts.join(", ")).into());
            }
            Err(e) => {
                d.set_ms_ready(false);
                d.set_ms_descriptor("".into());
                d.set_ms_status(if self.ms.iter().any(|r| r.busy) {
                    "Continue on the signer…".into()
                } else if self.ms.len() < n.max(0) as usize {
                    format!("{} of {n} keys added.", self.ms.len()).into()
                } else {
                    e.into()
                });
            }
        }
        d.set_ms_warnings(vm(warnings));
    }

    /// What the signer and the devices of this vault do on Create.
    /// How many of the vault's `total` keys are there; of an imported one's,
    /// how many have a place and whose device gave the key.
    fn ms_progress(&self, total: i32) -> String {
        let done = self.ms.iter().filter(|r| r.key.is_some()).count();
        if !self.ms.iter().any(|r| r.expected.is_some()) {
            return format!("{done} of {total} added");
        }
        let devices: Vec<_> = self.ms.iter().filter(|r| r.source == 3).collect();
        let checked = devices
            .iter()
            .filter(|r| r.key.is_some() && !r.unread)
            .count();
        let checks = match (devices.len(), checked) {
            (0, _) => String::new(),
            (1, 0) => " · Device not checked".into(),
            (1, _) => " · Device checked".into(),
            (2, 0) => " · Neither device checked".into(),
            (_, 0) => " · No device checked".into(),
            (n, c) => format!(" · {c} of {n} devices checked"),
        };
        format!("{done} of {total} keys assigned{checks}")
    }

    /// What the wizard's keys have shown so far, to note in the new vault.
    fn ms_checks(&self) -> Vec<Check> {
        self.ms
            .iter()
            .filter_map(|r| {
                let k = gallium_core::multisig::parse_key(r.key.as_deref()?).ok()?;
                match r.source {
                    3 if !r.unread => Some(Check::Key(k.fingerprint)),
                    // The signer makes no vault whose key files do not sign.
                    4 => Some(Check::Signed(k.fingerprint)),
                    0 | 1 if r.own_file => Some(Check::Signed(k.fingerprint)),
                    _ => None,
                }
            })
            .collect()
    }

    /// Notes in the wallet of `file` that `check` came out right just now.
    fn note_check(&mut self, file: &str, check: Check) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if let Some(s) = self.sessions.iter().find(|s| s.file == file) {
            s.wallet.borrow_mut().set_checked(check, now);
        }
        self.refresh_info();
    }

    fn ms_create_note(&self) -> String {
        let named = |want: fn(&str) -> bool| -> String {
            let mut names: Vec<&str> = Vec::new();
            for (i, id) in (0..).zip(MS_DEVICES) {
                if want(id) && self.ms.iter().any(|r| r.source == 3 && r.device == i) {
                    names.push(gallium_core::types::device_name(id));
                }
            }
            names.join(" and ")
        };
        let new_file = |r: &MsRow| r.own_file && r.seed.is_some() && matches!(r.source, 0 | 1);
        let mut t = format!(
            "Gallium Signer shows the {} keys and the first receiving address: check them. Then choose a password for {}the wallet file.",
            self.ms.len(),
            if self.ms.iter().any(new_file) {
                "each new key file and for "
            } else {
                ""
            }
        );
        let qr = named(|d| matches!(d, "passport" | "keycard-shell" | "coldcard-q"));
        if !qr.is_empty() {
            t += &format!(" It shows the setup as QR codes for {qr} to import.");
        }
        let later = named(|d| matches!(d, "bitbox02" | "ledger" | "coldcard"));
        if !later.is_empty() {
            t += &format!(
                " {later}: asked to keep the multisig the first time it signs or shows an address. Check the keys on its screen then."
            );
        }
        if self.ms.iter().any(|r| r.source == 3) {
            t += " After that you can test the signing keys.";
        }
        t
    }

    /// The open multisig wallets that have a key added here (not an imported
    /// one, which must stay as it is).
    fn ms_shared_keys(&self) -> Vec<String> {
        let mine: Vec<_> = self
            .ms
            .iter()
            .filter(|r| r.expected.is_none())
            .filter_map(|r| gallium_core::multisig::parse_key(r.key.as_deref()?).ok())
            .map(|k| k.xpub)
            .collect();
        self.sessions
            .iter()
            .filter_map(|s| {
                let w = s.wallet.borrow();
                w.keychains()
                    .iter()
                    .filter_map(|k| k.policy())
                    .any(|p| p.keys.iter().any(|k| mine.contains(&k.xpub)))
                    .then(|| w.name.clone())
            })
            .collect()
    }

    // ---- finish

    fn wizard_finish(&mut self) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        let source = d.get_source();
        let name = d.get_name().trim().to_string();
        let dust = self.settings.dust_threshold;
        let fail = |d: &WalletWizard, m: &str| {
            d.set_ok(false);
            d.set_message(m.into());
        };
        let go = |d: &WalletWizard| {
            d.set_busy(true);
            d.set_ok(true);
            d.set_message("".into());
        };
        if d.get_multisig() {
            let policy = match self.ms_policy(&d) {
                Ok(p) => p,
                Err(e) => return fail(&d, &e),
            };
            let seeds: Vec<SeedId> = self.ms.iter().filter_map(|r| r.seed).collect();
            let key_files: Vec<SeedId> = self
                .ms
                .iter()
                .filter(|r| r.own_file && (r.source == 0 || r.source == 1))
                .filter_map(|r| r.seed)
                .collect();
            let devices = self
                .ms
                .iter()
                .filter(|r| r.source == 3)
                .filter_map(|r| {
                    let k = gallium_core::multisig::parse_key(r.key.as_deref()?).ok()?;
                    Some((
                        k.fingerprint.to_string(),
                        MS_DEVICES[r.device.clamp(0, MS_DEVICES.len() as i32 - 1) as usize]
                            .to_string(),
                    ))
                })
                .collect();
            go(&d);
            self.signer.call(
                Request::CreateMultisig {
                    name,
                    network: Self::wizard_chain(&d).name().into(),
                    descriptor: policy.descriptor(),
                    seeds,
                    dust,
                    devices,
                    key_files,
                },
                Purpose::CreateSeed,
            );
            return;
        }
        // Private keys, a brain wallet, a SATSCARD: the wizard says which.
        if d.get_sweeping() {
            if let Err(e) = self.sweep_sign(&d) {
                fail(&d, &e);
            }
            return;
        }
        let device = source == 2 && wizard_device(d.get_device()).is_some();
        if source == 3 && self.wiz_seed.is_none() {
            // No keys entered: an empty wallet to import them into later.
            go(&d);
            self.signer.call(
                Request::CreateEmptyKeys {
                    name,
                    network: Self::wizard_chain(&d).name().into(),
                    dust,
                },
                Purpose::CreateSeed,
            );
            return;
        }
        match source {
            _ if source == 0 || source == 1 || source == 3 || device => {
                let Some((seed, _)) = self.wiz_seed else {
                    return fail(&d, "The signer has nothing for this yet: go back a step.");
                };
                go(&d);
                let req = if source == 3 {
                    Request::CreateFromKeys {
                        seed,
                        name,
                        keys: lookup::key_specs(&self.found),
                        dust,
                    }
                } else {
                    Request::CreateFromSeed {
                        seed,
                        name,
                        accounts: self.wizard_accounts(&d),
                        dust,
                        key_file: (source == 0 || (source == 1 && !d.get_from_key_file()))
                            && d.get_seed_place() == 1,
                    }
                };
                self.signer.call(req, Purpose::CreateSeed);
            }
            4 => {
                let chain = Self::wizard_chain(&d);
                match self.send_watch(Some(name), chain, &d.get_items(), d.get_xpub_type()) {
                    Ok(()) => go(&d),
                    Err(e) => fail(&d, &e),
                }
            }
            _ => {
                d.set_ok(true);
                d.set_message(PROTOTYPE.into());
            }
        }
    }

    /// The wizard's sweep as it stands, not signed: to the next receive
    /// address of the chosen wallet, handed out only once it is sent.
    fn sweep_build(&self, d: &WalletWizard) -> Result<SweepPlan, String> {
        let idx = d.get_destination().max(0) as usize;
        let s = self
            .sessions
            .get(idx)
            .ok_or("Choose a wallet to sweep to.")?;
        let w = s.wallet.borrow();
        let chain = Self::wizard_chain(d);
        if w.chain != chain {
            return Err(format!(
                "{} is on {}, the coins were looked up on {}.",
                w.name,
                w.chain.name(),
                chain.name()
            ));
        }
        let kc = s
            .recv_kcs
            .first()
            .copied()
            .ok_or("That wallet has no account to receive into.")?;
        let a = w
            .peek_fresh(kc, false)
            .ok_or("That wallet has no fresh address.")?;
        let to = w.addr(a).address.clone();
        let rate = d.get_sweep_rate() as f64;
        let sweep = gallium_core::sweep::build(&self.sweep_coins, &to, rate, w.tip())?;
        Ok(SweepPlan {
            sweep,
            to,
            rate,
            session: idx,
            keychain: kc,
            unused: w.unused_before_next(kc),
        })
    }

    /// One of the destination's server's estimates (0 slow, 1 normal, 2
    /// fast), within what the slider goes to.
    fn sweep_preset(&mut self, which: i32) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        let idx = d.get_destination().max(0) as usize;
        let Some(s) = self.sessions.get(idx) else {
            return;
        };
        let rate = fee_of(&s.client.fee_estimates(), which);
        d.set_sweep_rate(rate.max(1.0).min(d.get_sweep_max_rate() as f64) as f32);
        self.sweep_quote();
    }

    /// What the sweep costs at the rate set, and what there is to say
    /// about it.
    fn sweep_quote(&mut self) {
        let Some(d) = self.wizard.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        if self.sweep_coins.is_empty() {
            return;
        }
        let unit = self.unit.get();
        let (fee, arrives, warnings) = match self.sweep_build(&d) {
            Ok(p) => {
                let arrives = p.sweep.total - p.sweep.fee;
                let mut warnings = self.policy().fee_warnings(p.rate, p.sweep.fee, arrives);
                if p.unused >= RESTORE_GAP {
                    warnings.push(gap_warning(p.unused));
                }
                if p.sweep.left > 0 {
                    warnings.push(format!(
                        "Too many coins for one transaction: the {} largest go now, {} are left. Sweep again for those.",
                        p.sweep.psbt.inputs.len(),
                        p.sweep.left
                    ));
                }
                if p.sweep.immature > 0 {
                    warnings.push(format!(
                        "{} newly mined coin(s) are left out: they can be spent after 100 blocks.",
                        p.sweep.immature
                    ));
                }
                (fmt::sats(p.sweep.fee), fmt::amount(arrives, unit), warnings)
            }
            Err(e) => (String::new(), String::new(), vec![e]),
        };
        d.set_sweep_fee(fee.into());
        d.set_sweep_arrives(arrives.into());
        d.set_sweep_warnings(vm(warnings.into_iter().map(SharedString::from).collect()));
    }

    /// Builds the sweep (brain wallet, private keys) and asks the signer to
    /// sign it.
    fn sweep_sign(&mut self, d: &WalletWizard) -> Result<(), String> {
        let Some((seed, _)) = self.wiz_seed else {
            return Err("Enter the keys on the signer first.".into());
        };
        let SweepPlan {
            sweep,
            to,
            rate,
            session: idx,
            keychain,
            ..
        } = self.sweep_build(d)?;
        let s = self.sessions.get(idx).ok_or("the wallet was closed")?;
        let psbt = sweep.psbt.to_string();
        let dest_wallet = s.wallet_id;
        self.sweep_forget_tx();
        self.sweep = Some((sweep.psbt, idx, keychain));
        d.set_busy(true);
        d.set_ok(true);
        d.set_message(
            format!(
                "Sweeping {} sat (fee {} sat at {rate:.1} sat/vB) to {to}: confirm on the signer.",
                sweep.total - sweep.fee,
                sweep.fee
            )
            .into(),
        );
        self.signer.call(
            Request::SignHeld {
                seed,
                psbt,
                to: dest_wallet,
            },
            Purpose::SweepSign,
        );
        Ok(())
    }

    /// The signed sweep: checked against what was built, then sent.
    fn sweep_signed(&mut self, psbt: &str) {
        let Some((built, idx, kc)) = self.sweep.take() else {
            return;
        };
        let r = (|| {
            let mut p = bitcoin::Psbt::from_str(psbt).map_err(|e| e.to_string())?;
            if p.unsigned_tx != built.unsigned_tx {
                return Err("the signer returned a different transaction".to_string());
            }
            if !gallium_core::device::finalize(&mut p) {
                return Err("not every input is signed".into());
            }
            Ok(p.extract_tx_unchecked_fee_rate())
        })();
        match r {
            Ok(tx) => {
                self.sweep_tx = Some((tx, idx, kc, Sending::default()));
                self.sweep_send(false);
            }
            Err(e) => {
                if let Some(d) = &self.wizard {
                    d.set_busy(false);
                    d.set_ok(false);
                    d.set_message(format!("Not swept: {e}").into());
                }
            }
        }
    }

    /// Sends the signed sweep through the destination wallet's server, or
    /// (`other`) the one offered after a failure. It is kept until it is
    /// sent, another is made or the wizard is closed.
    fn sweep_send(&mut self, other: bool) {
        let Some((tx, idx, kc, sending)) = &mut self.sweep_tx else {
            return;
        };
        let Some(s) = self.sessions.get_mut(*idx) else {
            return;
        };
        let sent = sending.send(s.client.as_mut(), tx, other);
        if sent.is_ok() || sending.unsure() {
            // The address is used now, before the server says so.
            let mut w = s.wallet.borrow_mut();
            let next = w.peek_fresh(*kc, false).map(|a| w.addr(a).spk.clone());
            if next == tx.output.first().map(|o| o.script_pubkey.clone()) {
                w.reveal(*kc, false, gallium_core::wallet::DEFAULT_COMPARTMENT);
            }
        }
        match sent {
            Ok(txid) => {
                let name = s.wallet.borrow().name.clone();
                self.close_wizard();
                self.set_note(format!("Swept to {name}: transaction {txid}."));
            }
            Err(f) => {
                if let Some(d) = &self.wizard {
                    d.set_busy(false);
                    d.set_ok(false);
                    d.set_message("Signed, but not sent.".into());
                    d.set_sweep_failed(f.text.into());
                    d.set_other_server(f.other.into());
                }
            }
        }
    }

    fn sweep_forget_tx(&mut self) {
        self.sweep_tx = None;
        if let Some(d) = &self.wizard {
            d.set_sweep_failed("".into());
            d.set_other_server("".into());
        }
    }

    fn open_watch(&mut self, create: bool) {
        if let Some(d) = &self.watch {
            let _ = d.hide();
        }
        let d = WatchDialog::new().expect("dialog");
        d.set_create(create);
        d.set_name("Watch-only".into());
        d.set_networks(vm(Chain::ALL
            .iter()
            .map(|c| SharedString::from(c.name()))
            .collect()));
        d.set_types(vm(ScriptType::ALL
            .iter()
            .map(|t| SharedString::from(t.label()))
            .collect()));
        d.on_submit(with_app!(self.me, |a| a.watch_submit()));
        let weak = d.as_weak();
        d.on_dismiss(move || {
            if let Some(d) = weak.upgrade() {
                let _ = d.hide();
            }
        });
        let _ = d.show();
        self.watch = Some(d);
    }

    /// Checks the items here (so mistakes show without the signer), then
    /// sends them to the signer, which shows them and adds them.
    fn watch_submit(&mut self) {
        let Some(d) = self.watch.as_ref().map(|d| d.clone_strong()) else {
            return;
        };
        if d.get_busy() {
            return;
        }
        let create = d.get_create();
        let chain = if create {
            Chain::ALL[d.get_network().clamp(0, 3) as usize]
        } else {
            match self.session() {
                Some(s) => s.wallet.borrow().chain,
                None => return,
            }
        };
        let name = create.then(|| d.get_name().trim().to_string());
        match self.send_watch(name, chain, &d.get_items(), d.get_xpub_type()) {
            Ok(()) => {
                d.set_busy(true);
                d.set_ok(true);
                d.set_message("Check each item on the signer…".into());
            }
            Err(e) if e.is_empty() => {}
            Err(e) => {
                d.set_message(e.into());
                d.set_ok(false);
            }
        }
    }

    /// Checks xpubs, descriptors or addresses here, then asks the signer
    /// to watch them: in a new wallet named `name`, or (None) in the
    /// active one. An empty error: nothing to do.
    fn send_watch(
        &mut self,
        name: Option<String>,
        chain: Chain,
        text: &str,
        xpub_type: i32,
    ) -> Result<(), String> {
        let (items, errors) = gallium_core::watch::parse_list(text, chain);
        if !errors.is_empty() {
            let e: Vec<String> = errors
                .iter()
                .map(|(line, e)| format!("line {line}: {e}"))
                .collect();
            return Err(e.join("\n"));
        }
        if items.is_empty() {
            return Err(String::new());
        }
        let lines: Vec<String> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("//"))
            .map(String::from)
            .collect();
        let script_type = ScriptType::ALL[xpub_type.clamp(0, 3) as usize]
            .short()
            .to_string();
        match name {
            Some(name) => {
                self.signer.call(
                    Request::CreateWatchOnly {
                        name,
                        network: chain.name().into(),
                        items: lines,
                        script_type,
                        dust: self.settings.dust_threshold,
                    },
                    Purpose::CreateWatch,
                );
                Ok(())
            }
            None if self.wallet_call(
                self.active,
                move |wallet| Request::AddWatch {
                    wallet,
                    items: lines,
                    script_type,
                },
                |file| Purpose::Watch { file },
            ) =>
            {
                Ok(())
            }
            None => Err(String::new()),
        }
    }

    /// Keychains the signer added: watched here too.
    fn watched(
        &mut self,
        file: &str,
        keychains: &[gallium_core::persist::KeychainData],
        mut errors: Vec<String>,
    ) {
        let mut added = 0;
        if let Some(s) = self.session_by_file(file) {
            let mut w = s.wallet.borrow_mut();
            for k in keychains {
                match w.add_keychain_data(k, None) {
                    Ok(id) => {
                        added += 1;
                        if w.keychains()[id as usize].is_account() {
                            s.recv_kcs.push(id);
                        }
                    }
                    Err(e) => errors.push(e.to_string()),
                }
            }
            w.recompute();
        }
        if let Some(d) = &self.watch {
            d.set_busy(false);
            if errors.is_empty() {
                d.set_items("".into());
            }
            d.set_ok(errors.is_empty());
            d.set_message(
                format!(
                    "Now watching {added} more.{}{}",
                    if errors.is_empty() {
                        ""
                    } else {
                        " Not added: "
                    },
                    errors.join("; ")
                )
                .into(),
            );
        }
        self.refresh();
        self.refresh_info();
    }

    // ------------------------------------------------------------ settings

    fn open_settings(&mut self) {
        let d = SettingsDialog::new().expect("dialog");
        let st = &self.settings;
        d.set_unit(st.unit_sat as i32);
        d.set_rbf(st.rbf);
        d.set_change_outputs(st.change_outputs as i32);
        d.set_fee_preset(st.fee_preset as i32);
        d.set_spend_unconfirmed(st.spend_unconfirmed);
        d.set_warn_fee_rate(st.warn_fee_rate as i32);
        d.set_warn_fee_percent(st.warn_fee_percent as i32);
        d.set_dust(st.dust_threshold.min(i32::MAX as u64) as i32);
        d.set_notify_shown(self.notifier.supported() || cfg!(feature = "screenshot"));
        d.set_notify_why(crate::notify::WHY_BLOCKED.into());
        d.set_notify(st.notify);
        d.set_notify_amounts(st.notify_amounts);
        if st.notify {
            self.notifier.check();
        }
        d.set_tor_proxy(st.tor_proxy.as_str().into());
        if let Some(c) = gallium_harden::app_policy() {
            d.set_lock(c.name.into());
            d.set_lock_state(c.detail.into());
        }
        let protections: Vec<ProtectionRow> = gallium_harden::computer()
            .into_iter()
            .map(|p| ProtectionRow {
                name: p.name.into(),
                detail: p.detail.into(),
                word: p.word.into(),
                state: match p.state {
                    gallium_harden::State::On => 0,
                    gallium_harden::State::Partial => 1,
                    gallium_harden::State::Off => 2,
                    gallium_harden::State::Unused => 3,
                },
            })
            .collect();
        d.set_protections(vm(protections));
        let listeners = gallium_harden::listeners();
        d.set_listeners(listeners.map(|l| l.text()).unwrap_or_default().into());
        d.set_servers_at_once(st.servers_at_once.max(1) as i32);
        d.set_split_addresses(st.split_addresses);
        let servers = Rc::new(VecModel::from(
            st.servers
                .iter()
                .map(|s| ServerRow {
                    host: s.host.as_str().into(),
                    port: s.port as i32,
                    tls: s.tls,
                    network: s.network.as_str().into(),
                    on: s.enabled,
                    cert: cert_note(&st.certs, s).into(),
                })
                .collect::<Vec<_>>(),
        ));
        d.set_servers(ModelRc::from(servers.clone()));
        d.set_message(
            crate::settings::path()
                .map(|p| format!("Settings file: {}", p.display()))
                .unwrap_or_default()
                .into(),
        );
        let weak = d.as_weak();
        let list = servers.clone();
        d.on_add_server(move || {
            let Some(d) = weak.upgrade() else { return };
            let host = d.get_new_host().trim().to_string();
            match d.get_new_port().trim().parse::<u16>() {
                Ok(port) if !host.is_empty() && !host.contains(char::is_whitespace) => {
                    list.push(ServerRow {
                        host: host.into(),
                        port: port as i32,
                        tls: d.get_new_tls(),
                        network: Chain::ALL[d.get_new_network().clamp(0, 3) as usize]
                            .name()
                            .into(),
                        on: true,
                        cert: Default::default(),
                    });
                    d.set_new_host("".into());
                    d.set_adding(false);
                    d.set_ok(true);
                    d.set_message("".into());
                }
                _ => {
                    d.set_ok(false);
                    d.set_message("Enter a host name and a port number.".into());
                }
            }
        });
        let list = servers.clone();
        d.on_server_on(move |i, on| {
            let i = i as usize;
            if let Some(mut r) = slint::Model::row_data(&*list, i) {
                r.on = on;
                slint::Model::set_row_data(&*list, i, r);
            }
        });
        let list = servers.clone();
        d.on_remove_server(move |i| {
            if (i as usize) < slint::Model::row_count(&*list) {
                list.remove(i as usize);
            }
        });
        d.on_test_notification(with_app!(self.me, |a| a.notifier.test()));
        d.on_cancel(with_app!(self.me, |a| a.settings_dropped()));
        let me = self.me.clone();
        d.window().on_close_requested(move || {
            with_app!(me, |a| a.settings_dropped())();
            slint::CloseRequestResponse::HideWindow
        });
        d.on_certificates(with_app!(self.me, |a| a.open_certs()));
        d.on_signer_settings(with_app!(self.me, |a| a.signer.show_settings()));
        d.on_switch_on(with_app!(self.me, |a, i: i32, on: bool| a.set_switch(i, on)));
        d.on_save(with_app!(self.me, |a| a.save_settings()));
        d.set_switches_note("Asking Gallium Signer…".into());
        let _ = d.show();
        self.settings_dialog = Some(d);
        self.signer.call(Request::Switches, Purpose::Switches);
    }

    /// The signer's switches, shown in Settings → Devices.
    fn fill_switches(&mut self, switches: Vec<Switch>) {
        let Some(d) = &self.settings_dialog else {
            return;
        };
        self.switch_ids = switches.iter().map(|s| s.id.clone()).collect();
        let rows: Vec<SwitchRow> = switches
            .into_iter()
            .map(|s| SwitchRow {
                detail: s.about().into(),
                name: s.name.as_str().into(),
                on: s.on,
            })
            .collect();
        d.set_switches_note(if rows.is_empty() {
            "Gallium Signer has nothing to turn off".into()
        } else {
            "".into()
        });
        d.set_switches(ModelRc::new(VecModel::from(rows)));
    }

    /// Off applies at once; on is confirmed on the signer, and so is the
    /// screen reader off.
    fn set_switch(&mut self, i: i32, on: bool) {
        let Some(id) = usize::try_from(i).ok().and_then(|i| self.switch_ids.get(i)) else {
            return;
        };
        if let Some(d) = &self.settings_dialog {
            d.set_ok(true);
            d.set_message(
                if on || id == "screen-reader" {
                    "Confirm it on Gallium Signer…"
                } else {
                    ""
                }
                .into(),
            );
        }
        self.signer.call(
            Request::SetSwitch { id: id.clone(), on },
            Purpose::SetSwitch,
        );
    }

    /// Settings closed without saving.
    fn settings_dropped(&mut self) {
        if let Some(d) = &self.settings_dialog {
            let _ = d.hide();
        }
        // A test sent before the switch was saved may have set them up.
        if !self.settings.notify {
            self.notifier.turn_off();
        }
    }

    fn save_settings(&mut self) {
        let Some(d) = &self.settings_dialog else {
            return;
        };
        let servers: Vec<Server> = slint::Model::iter(&d.get_servers())
            .map(|r| Server {
                host: r.host.to_string(),
                port: r.port as u16,
                tls: r.tls,
                network: r.network.to_string(),
                enabled: r.on,
                cert: None,
            })
            .collect();
        if let Err(e) = Proxy::parse(&d.get_tor_proxy()) {
            d.set_ok(false);
            d.set_message(e.into());
            return;
        }
        let st = Settings {
            unit_sat: d.get_unit() == 1,
            rbf: d.get_rbf(),
            change_outputs: d.get_change_outputs().clamp(1, 8) as u32,
            fee_preset: d.get_fee_preset().clamp(0, 2) as u8,
            spend_unconfirmed: d.get_spend_unconfirmed(),
            warn_fee_rate: d.get_warn_fee_rate().max(1) as f64,
            warn_fee_percent: d.get_warn_fee_percent().max(1) as f64,
            dust_threshold: d.get_dust().max(0) as u64,
            notify: d.get_notify(),
            notify_amounts: d.get_notify_amounts(),
            servers,
            tor_proxy: d.get_tor_proxy().trim().to_string(),
            servers_at_once: d.get_servers_at_once().clamp(1, 5) as u32,
            split_addresses: d.get_split_addresses(),
            decoys: self.settings.decoys,
            privacy_key: self.settings.privacy_key.clone(),
            default_servers: self.settings.default_servers,
            certs: self.settings.certs.clone(),
        };
        match st.save() {
            Ok(_) => {
                let _ = d.hide();
                self.settings_dialog = None;
            }
            Err(e) => {
                d.set_ok(false);
                d.set_message(format!("Could not save: {e}").into());
            }
        }
        let servers_changed = Chain::ALL.iter().any(|c| {
            let (a, b) = (
                st.servers_for(c.name()),
                self.settings.servers_for(c.name()),
            );
            a.len() != b.len() || a.iter().zip(&b).any(|(a, b)| !a.same_endpoint(b))
        }) || st.tor_proxy != self.settings.tor_proxy
            || st.split_addresses != self.settings.split_addresses;
        // The system's question comes only now, not at the start.
        match (self.settings.notify, st.notify) {
            (false, true) => self.notifier.ask(),
            (true, true) => {}
            // Also when it was off: a test may have set them up.
            (_, false) => self.notifier.turn_off(),
        }
        self.unit
            .set(if st.unit_sat { Unit::Sat } else { Unit::Btc });
        for s in &self.sessions {
            let mut w = s.wallet.borrow_mut();
            w.dust_threshold = Amount::from_sat(st.dust_threshold);
        }
        self.settings = st;
        if servers_changed {
            // Reconnect every non-demo wallet (new first server or proxy).
            for i in 0..self.sessions.len() {
                let demo = self.sessions[i].wallet.borrow().demo;
                if !demo {
                    let c = self.make_client(&self.sessions[i].wallet.borrow());
                    let s = &mut self.sessions[i];
                    s.client = c;
                    s.watched = 0;
                }
            }
        }
        self.refresh();
    }

    /// Shows the notification that is due and answers what the system says.
    fn notify(&mut self) {
        use crate::notify::{Answer, Target, WHY_BLOCKED};
        self.notifier
            .show_due(self.settings.notify_amounts.then(|| self.unit.get()));
        for a in self.notifier.answers() {
            let (id, token) = match a {
                Answer::Allowed(ok) => {
                    self.notifier.allowed(ok);
                    let open = self.settings_dialog.as_ref();
                    if let Some(d) = open.filter(|d| d.window().is_visible()) {
                        d.set_notify_blocked(!ok);
                    } else if self.settings.notify && !ok {
                        self.set_note(format!("Notifications are not shown. {WHY_BLOCKED}"));
                    }
                    continue;
                }
                Answer::Clicked { id, token } => (id, token),
            };
            self.ui.window().set_minimized(false);
            // macOS brings Gallium to the front itself.
            #[cfg(not(target_os = "macos"))]
            front::raise(self.ui.window());
            #[cfg(target_os = "linux")]
            front::token::set(token);
            #[cfg(not(target_os = "linux"))]
            let _ = token;
            // What opens is a new window, also when one is open already:
            // on Wayland only a new one comes to the front by itself.
            match self.notifier.target(&id) {
                Target::Tx(wallet, txid) => {
                    // Not any wallet with the transaction: a payment from
                    // one open wallet to another is in both. Closed since:
                    // nothing to open.
                    if let Some(i) = self.sessions.iter().position(|s| s.key == wallet) {
                        if i != self.active {
                            self.switch_to(i);
                        }
                        self.open_tx(&txid.to_string());
                    }
                }
                Target::Alerts => {
                    self.alerts_dialog = None;
                    self.open_alerts();
                }
                Target::About => {
                    self.about = None;
                    self.open_about();
                }
                Target::Nothing => {}
            }
            #[cfg(target_os = "linux")]
            front::token::use_left(self.ui.window());
        }
    }

    fn open_about(&mut self) {
        let d = self.about.get_or_insert_with(|| {
            let d = AboutDialog::new().expect("dialog");
            escape_hides!(d);
            d
        });
        let _ = d.show();
    }

    fn open_alerts(&mut self) {
        if self.alerts_dialog.is_none() {
            let d = AlertsDialog::new().expect("dialog");
            escape_hides!(d);
            d.on_filter_changed(with_app!(self.me, |a| a.fill_alerts()));
            d.on_copy(with_app!(self.me, |a, text: SharedString| {
                a.copy(text.as_str());
            }));
            d.on_open_tx(with_app!(self.me, |a, row: i32| a.alert_open_tx(row)));
            // The active wallet's alerts first ("All open wallets" is 0).
            d.set_wallet_index(self.active as i32 + 1);
            self.alerts_dialog = Some(d);
        }
        self.fill_alerts();
        if let Some(d) = &self.alerts_dialog {
            let _ = d.show();
        }
    }

    /// The alerts of the chosen wallet (or every open one), newest first.
    fn fill_alerts(&mut self) {
        let Some(d) = &self.alerts_dialog else { return };
        let mut names: Vec<SharedString> = vec!["All open wallets".into()];
        names.extend(
            self.sessions
                .iter()
                .map(|s| SharedString::from(s.wallet.borrow().name.as_str())),
        );
        let pick = (d.get_wallet_index().max(0) as usize).min(self.sessions.len());
        d.set_wallets(vm(names));
        d.set_wallet_index(pick as i32);
        let mut all: Vec<(u64, usize, AlertRow)> = Vec::new();
        for (i, s) in self.sessions.iter().enumerate() {
            if pick != 0 && pick != i + 1 {
                continue;
            }
            let w = s.wallet.borrow();
            for a in w.alerts() {
                let txid = a.txid.map(|t| t.to_string()).unwrap_or_default();
                all.push((
                    a.time,
                    i,
                    AlertRow {
                        date: fmt::date(a.time).into(),
                        wallet: w.name.as_str().into(),
                        tx: fmt::short(&txid).into(),
                        txid: txid.into(),
                        text: fmt::shown(a.text.clone()).into(),
                    },
                ));
            }
        }
        all.sort_by_key(|(t, _, _)| std::cmp::Reverse(*t));
        self.alert_sessions = all.iter().map(|(_, i, _)| *i).collect();
        self.alerts_seen = self.alert_count();
        d.set_empty_text(
            if pick == 0 {
                "No alerts in any open wallet."
            } else {
                "No alerts for this wallet."
            }
            .into(),
        );
        if d.get_selected() >= all.len() as i32 {
            d.set_selected(-1);
        }
        d.set_rows(vm(all.into_iter().map(|(_, _, r)| r).collect()));
    }

    fn alert_count(&self) -> usize {
        self.sessions
            .iter()
            .map(|s| s.wallet.borrow().alerts().len())
            .sum()
    }

    /// Opens the transaction of alert `row`, in its wallet's tab.
    fn alert_open_tx(&mut self, row: i32) {
        let Some(d) = &self.alerts_dialog else { return };
        let Some(r) = usize::try_from(row)
            .ok()
            .and_then(|i| d.get_rows().row_data(i))
        else {
            return;
        };
        let Some(&session) = self.alert_sessions.get(row as usize) else {
            return;
        };
        if r.txid.is_empty() {
            return;
        }
        if session != self.active {
            self.switch_to(session);
        }
        self.open_tx(r.txid.as_str());
    }

    // ------------------------------------------------------------ status

    fn refresh_status(&self) {
        let unit = self.unit.get();
        match self.session() {
            Some(s) => {
                let w = s.wallet.borrow();
                let b = w.total_balance();
                self.ui
                    .set_balance(format!("Balance: {}", fmt::amount(b.total(), unit)).into());
                let mut extra = Vec::new();
                if b.unconfirmed > 0 {
                    extra.push(format!("{} unconfirmed", fmt::amount(b.unconfirmed, unit)));
                }
                if b.frozen > 0 {
                    extra.push(format!("{} frozen", fmt::amount(b.frozen, unit)));
                }
                if b.watched > 0 {
                    extra.push(format!("{} watched", fmt::amount(b.watched, unit)));
                }
                self.ui.set_balance_extra(extra.join("  ·  ").into());
                self.ui.set_demo(w.demo);
                let tip = if w.tip() > 0 {
                    format!("  ·  block {}", w.tip())
                } else {
                    String::new()
                };
                self.ui
                    .set_connection(format!("{}{tip}", s.client.description()).into());
                self.ui.set_connected(s.client.connected());
            }
            None => {
                self.ui.set_balance("".into());
                self.ui.set_balance_extra("".into());
                self.ui.set_demo(false);
                self.ui.set_connection("".into());
                self.ui.set_connected(false);
            }
        }
        let (ok, mut text) = self.signer.status();
        if let Some((note, at)) = &self.note
            && at.elapsed() < Duration::from_secs(NOTE_SECS)
        {
            text = format!("{text}  ·  {note}");
        }
        self.ui.set_signer_ok(ok);
        self.ui.set_signer_text(text.into());
        let alerts = self
            .session()
            .map(|s| s.wallet.borrow().alerts().len())
            .unwrap_or(0);
        self.ui.set_alerts(alerts as i32);
    }
}

/// What the Send form can spend right now, by the builder's rules: the
/// chosen coins if any, else the compartment's coins; frozen coins and
/// (unless allowed in Settings) unconfirmed payments from others are
/// counted apart.
/// "1 of 2 signatures: …" for a multisig PSBT that is not complete.
/// Stands for a wallet in decoy choices and their cache: a hash of its
/// first address (or of its name).
fn wallet_tag(w: &Wallet) -> [u8; 32] {
    let tag = w
        .addresses()
        .first()
        .map(|a| a.spk.to_bytes())
        .unwrap_or_else(|| w.name.as_bytes().to_vec());
    bitcoin::hashes::sha256::Hash::hash(&tag).to_byte_array()
}

fn signatures_left(psbt: &bitcoin::Psbt) -> String {
    let mut worst: Option<(usize, usize)> = None;
    for i in &psbt.inputs {
        if i.final_script_witness.is_some() {
            continue;
        }
        let Some((m, keys)) = i
            .witness_script
            .as_ref()
            .and_then(|w| gallium_core::multisig::parse_script(w))
        else {
            continue;
        };
        let have = keys
            .iter()
            .filter(|k| i.partial_sigs.contains_key(k))
            .count();
        if worst.is_none_or(|(h, n)| have * n < h * m) {
            worst = Some((have, m));
        }
    }
    match worst {
        Some((have, need)) => format!(
            "{have} of {need} signatures. Another key must sign: Copy PSBT and paste it back signed, or sign with another wallet that has a key."
        ),
        None => "Not every input is signed yet: another device must sign too.".into(),
    }
}

fn spendable_text(
    w: &Wallet,
    comp: CompartmentId,
    chosen: &[OutPoint],
    policy: &SendPolicy,
    unit: Unit,
) -> String {
    let coins: Vec<&gallium_core::wallet::Utxo> = if chosen.is_empty() {
        w.utxos().filter(|u| u.compartment == comp).collect()
    } else {
        chosen.iter().filter_map(|op| w.utxo(op)).collect()
    };
    let (mut ok, mut frozen, mut waiting) = (0u64, 0u64, 0u64);
    for u in &coins {
        let v = u.txout.value.to_sat();
        if u.frozen {
            frozen += v;
        } else if u.height.is_none() && u.external && !policy.spend_unconfirmed {
            waiting += v;
        } else {
            ok += v;
        }
    }
    let mut text = format!("spendable {}", fmt::amount(ok, unit));
    if !chosen.is_empty() {
        let n = coins.len();
        text += &format!(" from {n} chosen coin{}", if n == 1 { "" } else { "s" });
    }
    let mut extra = Vec::new();
    if waiting > 0 {
        extra.push(format!(
            "{} unconfirmed, waiting",
            fmt::amount(waiting, unit)
        ));
    }
    if frozen > 0 {
        extra.push(format!("{} frozen", fmt::amount(frozen, unit)));
    }
    if !extra.is_empty() {
        text += &format!(" (+{})", extra.join(", "));
    }
    text
}

/// A whole address in groups of 4, on as few lines of at most `most`
/// groups as hold it, shared out evenly (11 groups: 6 and 5, not 8 and 3).
pub(crate) fn addr_lines(addr: &str, most: usize) -> Vec<AddrLine> {
    let mut groups = fmt::groups(addr)
        .into_iter()
        .map(|(text, strong)| AddrGroup {
            text: text.into(),
            strong,
        });
    let lines = groups.len().div_ceil(most);
    (0..lines)
        .map(|i| {
            // What is left, over the lines left: the longer ones first.
            let n = groups.len().div_ceil(lines - i);
            let line: Vec<AddrGroup> = groups.by_ref().take(n).collect();
            let text: Vec<&str> = line.iter().map(|g| g.text.as_str()).collect();
            AddrLine {
                text: text.join(" ").into(),
                groups: vm(line),
            }
        })
        .collect()
}

/// The most groups on a line of a flow card: two lines hold every address in use.
const FLOW_GROUPS: usize = 8;

/// Flow cards for the flow view: inputs, then outputs with the fee last.
fn flow_cards(w: &Wallet, f: &Flow, unit: Unit) -> (Vec<FlowCard>, Vec<FlowCard>) {
    let grey = slint::Color::from_rgb_u8(0x9a, 0xa0, 0xa8);
    let fee_color = slint::Color::from_rgb_u8(0xe0, 0x7a, 0x3e);
    let card = |it: &gallium_core::wallet::FlowItem, input: bool| {
        let (tag, color, addr) = match it.owner {
            Owner::Mine {
                addr,
                compartment,
                change,
            } => {
                let c = w.compartment(compartment);
                let name = c.map(|c| c.name.as_str()).unwrap_or("?");
                let color = c.map(|c| fmt::rgb(c.color)).unwrap_or(grey);
                let tag = if input {
                    name.to_uppercase()
                } else if change {
                    format!("CHANGE → {}", name.to_uppercase())
                } else {
                    format!("TO YOUR WALLET · {}", name.to_uppercase())
                };
                (tag, color, addr as i32)
            }
            Owner::External => (
                (if input { "EXTERNAL" } else { "SENT TO" }).to_string(),
                grey,
                -1,
            ),
        };
        let bare = fmt::shown(it.address.clone().unwrap_or_default());
        let lines = addr_lines(&bare, FLOW_GROUPS);
        FlowCard {
            tag: tag.into(),
            rows: (lines.len() + usize::from(!it.label.is_empty())) as i32,
            lines: vm(lines),
            note: it.label.as_str().into(),
            qr: if bare.is_empty() {
                Default::default()
            } else {
                qr::image(&bare)
            },
            qr_text: bare.into(),
            addr,
            amount: it
                .amount
                .map(|a| fmt::amount(a, unit))
                .unwrap_or_else(|| "?".into())
                .into(),
            color,
            band: 0.0,
            offset: 0.0,
        }
    };
    let mut ins: Vec<FlowCard> = f.inputs.iter().map(|i| card(i, true)).collect();
    let mut outs: Vec<FlowCard> = f.outputs.iter().map(|o| card(o, false)).collect();
    outs.push(FlowCard {
        tag: "FEE".into(),
        rows: 1,
        note: match f.fee {
            Some(fee) => format!("{:.1} sat/vB · {:.0} vB", fee as f64 / f.vsize, f.vsize),
            None => "paid by the sender".into(),
        }
        .into(),
        amount: f
            .fee
            .map(|a| fmt::amount(a, unit))
            .unwrap_or_else(|| "?".into())
            .into(),
        color: fee_color,
        addr: -1,
        ..Default::default()
    });
    let tallest = ins.iter().chain(&outs).map(|c| c.rows).max().unwrap_or(1);
    for c in ins.iter_mut().chain(&mut outs) {
        c.rows = tallest;
    }
    let in_amounts: Vec<Option<u64>> = f.inputs.iter().map(|i| i.amount).collect();
    let out_amounts: Vec<Option<u64>> = f.outputs.iter().map(|o| o.amount).chain([f.fee]).collect();
    let rows = ins.len().max(outs.len());
    let (bin, bout) = flow_bands(&in_amounts, &out_amounts, rows);
    for (c, (band, offset)) in ins.iter_mut().zip(bin) {
        (c.band, c.offset) = (band, offset);
    }
    for (c, (band, offset)) in outs.iter_mut().zip(bout) {
        (c.band, c.offset) = (band, offset);
    }
    (ins, outs)
}

/// (thickness, offset) per card.
type Bands = Vec<(f32, f32)>;

/// Sankey bands for the flow view: (thickness, offset from the centre
/// bar's middle) in pixels, per input and per output. Both sides share one
/// scale, so sats in and out look the same; tiny amounts still get a
/// visible sliver and no band is thicker than a card. Each side's stack is
/// centred on the bar.
fn flow_bands(ins: &[Option<u64>], outs: &[Option<u64>], rows: usize) -> (Bands, Bands) {
    const MIN: f32 = 3.0;
    const MAX: f32 = 40.0;
    let budget = (rows as f32 * 30.0).clamp(24.0, 160.0);
    let total = |a: &[Option<u64>]| a.iter().flatten().sum::<u64>();
    let scale = budget / total(ins).max(total(outs)).max(1) as f32;
    let side = |a: &[Option<u64>]| {
        let bands: Vec<f32> = a
            .iter()
            .map(|v| v.map_or(MIN, |v| (v as f32 * scale).clamp(MIN, MAX)))
            .collect();
        let mut y = -bands.iter().sum::<f32>() / 2.0;
        bands
            .into_iter()
            .map(|b| {
                let r = (b, y);
                y += b;
                r
            })
            .collect()
    };
    (side(ins), side(outs))
}

/// Scripted steps for `--screenshot` (headless rendering of every window).
#[cfg(feature = "screenshot")]
impl App {
    /// A payment from someone else on the demo chain to a fresh address
    /// of the first wallet (compartment `comp`, script type `ty`).
    fn shot_pay(&mut self, comp: usize, ty: ScriptType, sats: u64, confirm: bool) {
        let spk = {
            let mut w = self.sessions[0].wallet.borrow_mut();
            let comp = w.compartments().get(comp).map(|c| c.id).unwrap_or(0);
            let kc = w
                .keychains()
                .iter()
                .find(|k| k.script_type() == Some(ty))
                .map(|k| k.id);
            match kc.and_then(|kc| w.reveal(kc, false, comp)) {
                Some(id) => w.addr(id).spk.clone(),
                None => return,
            }
        };
        let mut c = self.chain.borrow_mut();
        c.incoming(&spk, Amount::from_sat(sats), ScriptType::P2wpkh);
        if confirm {
            c.mine(1);
        }
    }

    /// Dust (546 sat) to up to five used addresses of the first wallet.
    fn shot_dust(&mut self) {
        let targets: Vec<_> = self.sessions[0]
            .wallet
            .borrow()
            .addresses()
            .iter()
            .filter(|a| a.tx_count > 0)
            .take(5)
            .map(|a| (a.spk.clone(), Amount::from_sat(546)))
            .collect();
        if !targets.is_empty() {
            self.chain
                .borrow_mut()
                .incoming_many(&targets, ScriptType::P2wpkh);
        }
    }

    pub fn shot_scenario(&mut self) {
        // Some payments to different compartments and types, some confirmed.
        for (comp, ty, sats, confirm) in [
            (0, 0, 1_250_000, true),
            (1, 1, 48_000_000, true),
            (2, 2, 3_300_000, true),
            (3, 3, 760_000, false),
            (1, 0, 15_000_000, true),
        ] {
            self.shot_pay(comp, ScriptType::ALL[ty], sats, confirm);
        }
        // Bulk history, synchronously.
        let ours = self.sessions[0].wallet.borrow_mut().demo_addresses(10);
        let (tip, time) = {
            let c = self.chain.borrow();
            (c.height(), c.tip_time())
        };
        self.chain
            .borrow_mut()
            .inject_history(gallium_chain::demo::generate_history(
                &ours, 3000, tip, time,
            ));
        // A watched address (no key here) with a coin, received last.
        let spk = {
            let mut w = self.sessions[0].wallet.borrow_mut();
            let item = gallium_core::watch::WatchItem::Address(
                bitcoin::Address::from_str("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
                    .expect("address")
                    .assume_checked(),
            );
            w.add_watch(&item, ScriptType::P2wpkh, 0)
                .ok()
                .and_then(|kc| w.addresses().iter().find(|a| a.keychain == kc))
                .map(|a| a.spk.clone())
        };
        self.chain.borrow_mut().mine(2);
        self.tick();
        if let Some(spk) = spk {
            self.chain.borrow_mut().incoming(
                &spk,
                Amount::from_sat(150_000_000),
                ScriptType::P2wpkh,
            );
            self.chain.borrow_mut().mine(1);
            self.tick();
        }
        self.shot_dust();
        self.tick();
        self.tick();
    }

    pub fn shot_tab(&mut self, tab: i32) {
        let g = self.ui.global::<WalletUi>();
        if tab == 3 {
            // Addresses sorted by balance, largest first, one frozen.
            g.set_addr_sort_col(6);
            g.set_addr_sort_asc(false);
            let id = self.sessions[0]
                .wallet
                .borrow()
                .utxos()
                .next()
                .map(|u| u.addr);
            if let Some(id) = id {
                self.sessions[0]
                    .wallet
                    .borrow_mut()
                    .set_address_frozen(id, true);
            }
        }
        g.set_tab(tab);
        self.refresh();
    }

    pub fn shot_receive(&mut self) {
        self.recv_new(true);
        self.recv_new(true);
    }

    /// Asked for one more address than others would find.
    pub fn shot_receive_gap(&mut self) {
        for _ in 0..RESTORE_GAP {
            self.recv_new(true);
        }
        self.recv_new(false);
    }

    /// Returns what "Pay to" really has: the picture shows an address no
    /// wallet accepts, which Review would refuse too.
    pub fn shot_send(&mut self) -> SharedString {
        let addr = {
            let w = self.sessions[0].wallet.borrow();
            let a = Address::from_script(
                &gallium_chain::demo::random_external_spk(ScriptType::P2tr),
                w.network(),
            )
            .expect("valid script");
            a.to_string()
        };
        let g = self.ui.global::<WalletUi>();
        g.set_send_to(format!("bitcoin:{addr}?amount=0.12&label=Rent%20December").into());
        g.set_send_comp(1);
        self.refresh_send();
        let to = g.get_send_to();
        g.set_send_to(fmt::shown(to.to_string()).into());
        to
    }

    /// The server lies: a forged spend of a coin, a tampered parent.
    pub fn shot_lies(&mut self) {
        {
            let w = self.sessions[0].wallet.borrow();
            let mut chain = self.chain.borrow_mut();
            if let Some(op) = w.utxos().next().map(|u| u.outpoint) {
                chain.lie_forged_spend(op);
            }
            if let Some(spk) = w
                .addresses()
                .iter()
                .find(|a| a.revealed)
                .map(|a| a.spk.clone())
            {
                chain.lie_tampered_parent(&spk, Amount::from_sat(120_000));
            }
        }
        self.tick();
        self.tick();
    }

    pub fn shot_settings(&mut self) {
        self.settings.servers = vec![
            Server {
                host: "electrum.example.org".into(),
                port: 50002,
                tls: true,
                network: "Mainnet".into(),
                enabled: true,
                cert: None,
            },
            Server {
                host: "10.0.0.5".into(),
                port: 50001,
                tls: false,
                network: "Mainnet".into(),
                enabled: true,
                cert: None,
            },
            Server {
                host: "fulcrum.example.net".into(),
                port: 50002,
                tls: true,
                network: "Mainnet".into(),
                enabled: false,
                cert: None,
            },
        ];
        self.settings
            .servers
            .extend(crate::settings::default_servers());
        self.settings.certs = vec![crate::settings::KnownCert {
            server: "electrum.example.org:50002".into(),
            fingerprint: "ab".repeat(32),
            trusted: true,
            expired_ok: false,
            subject: "CN=electrum.example.org".into(),
            issuer: "CN=electrum.example.org".into(),
            not_after: 1_900_000_000,
            decided: 1_766_000_000,
            der: String::new(),
        }];
        self.open_settings();
        let switch = |id: &str, name: &str, on: bool| Switch {
            id: id.into(),
            name: name.into(),
            on,
        };
        self.fill_switches(vec![
            switch("passport", "Passport", true),
            switch("keycard-shell", "Keycard Shell", true),
            switch("keycard", "Keycard", true),
            switch("bitbox02", "BitBox02", true),
            switch("trezor", "Trezor", false),
            switch("ledger", "Ledger", false),
            switch("coldcard", "Coldcard", true),
            switch("coldcard-q", "Coldcard Q", true),
            switch("tapsigner", "TAPSIGNER", true),
            switch("tangem", "Tangem", true),
            switch("camera", "Camera", true),
            switch("nfc", "NFC", false),
            switch("bluetooth", "Bluetooth", true),
            switch("bluetooth-window", "Bluetooth window", true),
        ]);
    }

    /// A page of the Information window, as for a vault with some checks.
    pub fn shot_info_page(&mut self, page: i32) {
        let Some(d) = &self.info else { return };
        d.set_page(page);
        let row = |name: &str, key: &str, state, hw, note: &str| CheckRow {
            name: name.into(),
            key: key.into(),
            note: note.into(),
            state,
            key_file: false,
            hw,
        };
        d.set_checks(vm(vec![
            row(
                "Trezor",
                "73c5da0a",
                2,
                2,
                "Passed the signing test on 31 Dec 2026.",
            ),
            row(
                "Tangem",
                "28645006",
                1,
                4,
                "Gave this vault's public key on 31 Dec 2026. No signing test yet.",
            ),
            row("Held elsewhere", "b8688df1", 3, 0, "Not tested from here."),
        ]));
        d.set_backup_matched(true);
        d.set_backup_note("Compared with this vault on 31 Dec 2026: the same.".into());
    }

    pub fn shot_settings_page(&mut self, page: i32) {
        if let Some(d) = &self.settings_dialog {
            d.set_page(page);
            // A Mac's (nothing was asked of the computer here).
            let on = |name: &str, detail: &str| ProtectionRow {
                name: name.into(),
                detail: detail.into(),
                word: "On".into(),
                state: 0,
            };
            d.set_protections(vm(vec![
                on(
                    "Secure Boot",
                    "Full Security: this Mac starts only macOS as Apple signed it.",
                ),
                on(
                    "System Integrity Protection",
                    "Other programs cannot change macOS itself, not even with an administrator's rights.",
                ),
            ]));
        }
    }

    pub fn shot_new_wallet(&mut self) {
        self.open_new_dialog();
    }

    /// Screenshots of the wizard: (file, importing, first-page card,
    /// step position).
    pub const WIZARD_SHOTS: [(&'static str, bool, i32, i32); 54] = [
        ("import-hw-details", true, 2, 1),
        ("import-keys-details", true, 3, 1),
        ("import-watch-details", true, 4, 1),
        ("new-1-start", false, 0, 0),
        ("new-2-type", false, 0, 1),
        ("new-3-seed", false, 0, 2),
        ("new-hw-2-details", false, 3, 1),
        ("new-hw-3-connect", false, 3, 2),
        ("new-hw-3-read", false, 3, 2),
        ("new-hw-4-accounts", false, 2, 3),
        ("new-hw-passport", false, 4, 2),
        ("import-1-start", true, 0, 0),
        ("import-2-seed", true, 0, 1),
        ("import-3-enter", true, 0, 2),
        ("import-4-accounts", true, 0, 3),
        ("import-5-finish", true, 0, 4),
        ("import-brain", true, 7, 1),
        ("new-keys-empty", false, 12, 3),
        ("sweep-1-start", true, 0, 0),
        ("import-sweep-keys", true, 5, 1),
        ("import-sweep-keys-ready", true, 5, 2),
        ("new-ms-rule", false, 1, 1),
        ("new-ms-keys", false, 1, 2),
        ("new-ms-add", false, 1, 2),
        ("new-ms-seed", false, 1, 2),
        ("new-ms-edit", false, 1, 2),
        ("new-ms-review", false, 1, 3),
        ("new-ms-finish", false, 1, 4),
        ("import-shares", true, 0, 1),
        ("import-keys-addresses", true, 3, 3),
        ("import-brain-sweep", true, 7, 3),
        ("import-satscard", true, 6, 2),
        ("new-hw-untested", false, 6, 1),
        ("import-hw-untested", true, 2, 1),
        ("new-hw-tapsigner", false, 7, 2),
        ("new-hw-tangem", false, 5, 2),
        ("new-hw-keycard-shell", false, 8, 2),
        ("new-hw-keycard", false, 9, 2),
        ("new-hw-coldcard", false, 10, 2),
        ("new-hw-coldcard-q", false, 11, 2),
        ("import-ms-keys", true, 1, 2),
        ("import-ms-file", true, 1, 1),
        ("import-ms-no-file", true, 1, 1),
        ("import-key-file", true, 0, 1),
        ("new-ms-key-files", false, 1, 2),
        ("import-electrum", true, 0, 1),
        ("import-electrum-hex", true, 0, 1),
        ("import-electrum-accounts", true, 0, 3),
        ("new-3-electrum", false, 0, 2),
        ("new-ms-devices", false, 1, 2),
        ("new-ms-connect", false, 1, 2),
        ("import-ms-where", true, 1, 2),
        ("new-ms-restore", false, 1, 4),
        ("new-ms-unkept", false, 1, 4),
    ];

    /// Key files as the signer would list them, for screenshots.
    fn shot_key_files(&mut self) {
        self.key_files = vec![
            gallium_pipe::KeyFileInfo {
                id: "0".repeat(32),
                label: "Savings".into(),
                network: "Mainnet".into(),
                fingerprint: "73c5da0a".into(),
                place: "drive KEYS".into(),
            },
            gallium_pipe::KeyFileInfo {
                id: "1".repeat(32),
                label: "Family vault [9a6a2580]".into(),
                network: "Mainnet".into(),
                fingerprint: "9a6a2580".into(),
                place: "this computer".into(),
            },
        ];
        self.fill_key_files();
    }

    /// A sample multisig key (BIP48) of a well-known test seed.
    fn sample_ms_key(words: &str) -> String {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let (_, s) = Wallet::from_mnemonic("k", Chain::Mainnet, words, "", &[]).expect("seed");
        let master = *s.master.as_deref().expect("master");
        let path = gallium_core::multisig::bip48_path(0, 0, ScriptType::P2wshMulti).expect("path");
        let x = master.derive_priv(&secp, &path).expect("derive");
        gallium_core::multisig::MultiKey {
            fingerprint: master.fingerprint(&secp),
            path,
            xpub: bitcoin::bip32::Xpub::from_priv(&secp, &x),
        }
        .expr()
    }

    pub fn shot_wizard(&mut self, i: usize) {
        let (name, importing, choice, position) = Self::WIZARD_SHOTS[i];
        self.open_wizard(importing);
        let Some(d) = &self.wizard else { return };
        d.set_choice(choice);
        d.set_position(position);
        // Opened from the menu's Sweep private key….
        // Opened from Wallet → Sweep…: the cards are only what can be
        // swept (private keys first).
        if name.starts_with("sweep-") {
            d.set_sweep_only(true);
            d.set_choice(0);
        }
        match name {
            "new-2-type" => {
                d.set_advanced(true);
                d.set_custom_path("m/84'/0'/7'".into());
                self.path_edited();
            }
            "import-hw-untested" => d.set_hw_device(5),
            "import-2-seed" => d.set_passphrase(true),
            "import-3-enter" | "import-4-accounts" | "import-5-finish" => {
                d.set_seed_ok(true);
                d.set_seed_status("Checked · fingerprint 73c5da0a".into());
                d.set_name("Old Electrum wallet".into());
                // Sample lookups: native segwit 0 and 1 and nested used.
                let keys = ScriptType::ALL
                    .iter()
                    .flat_map(|t| {
                        (0..5).map(move |n| gallium_pipe::AccountKey {
                            script_type: t.short().into(),
                            account: n,
                            path: format!("{}'/0'/{n}'", t.purpose()),
                            xpub: String::new(),
                            fingerprint: "73c5da0a".into(),
                            old_mpk: None,
                        })
                    })
                    .collect();
                self.found = lookup::found(keys);
                lookup::apply(
                    &mut self.found,
                    &[
                        (0, 14, 1_234_000),
                        (1, 3, 50_000),
                        (2, 0, 0),
                        (5, 0, 0),
                        (10, 3, 0),
                        (15, 0, 0),
                    ],
                );
                d.set_scan_status("Looked up 6 accounts: 3 with history.".into());
                self.refresh_found();
            }
            "new-3-seed" => {
                d.set_seed_ok(true);
                d.set_seed_status("Made · fingerprint 9cea1104".into());
            }
            // As on macOS.
            "new-hw-3-connect" => d.set_bluetooth(true),
            "new-hw-3-read" => {
                d.set_bluetooth(true);
                d.set_seed_ok(true);
                d.set_seed_status("Read from Trezor · fingerprint 73c5da0a · 15 accounts".into());
                d.set_device_passphrase(2);
            }
            "import-brain" => d.set_brain_understood(true),
            "new-ms-add" => d.set_ms_dialog(1),
            "new-ms-seed" => d.set_ms_dialog(2),
            "new-ms-devices" | "new-ms-connect" => {
                d.set_bluetooth(true);
                d.set_ms_pick(3);
                d.set_ms_pick_device(1);
                d.set_ms_dialog(if name == "new-ms-devices" { 2 } else { 5 });
            }
            "new-ms-keys" | "new-ms-edit" | "new-ms-review" | "new-ms-finish"
            | "new-ms-restore" | "new-ms-unkept" => {
                d.set_name("Family vault".into());
                let d = d.clone_strong();
                self.ms_changed();
                let a = Self::sample_ms_key(
                    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                );
                let b = Self::sample_ms_key(
                    "legal winner thank year wave sausage worth useful legal winner thank yellow",
                );
                let c = Self::sample_ms_key(
                    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
                );
                self.ms.push(MsRow {
                    source: 0,
                    ..Default::default()
                });
                self.ms[0].key = Some(a);
                self.ms[0].seed = Some(0);
                self.ms[0].status = "Made on the signer".into();
                self.ms.push(MsRow {
                    source: 3,
                    device: 1,
                    busy: true,
                    ..Default::default()
                });
                self.ms.push(MsRow {
                    source: 2,
                    ..Default::default()
                });
                self.ms_text(2, &c);
                if matches!(
                    name,
                    "new-ms-review" | "new-ms-finish" | "new-ms-restore" | "new-ms-unkept"
                ) {
                    self.ms[1].busy = false;
                    self.ms[1].status = "Read from the device".into();
                    self.ms[1].key = Some(b);
                }
                self.ms_refresh();
                // Not real seeds: nothing to forget.
                for r in &mut self.ms {
                    r.seed = None;
                }
                if name == "new-ms-restore" {
                    self.setup_kept("Saved KEYS/Family vault.txt: public keys only.", 2);
                }
                if name == "new-ms-unkept" {
                    d.set_ms_dialog(7);
                }
                if name == "new-ms-edit" {
                    d.set_ms_edit(0);
                    d.set_ms_dialog(3);
                }
            }
            "import-ms-keys" | "import-ms-where" => {
                let d = d.clone_strong();
                let keys: String = [
                    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                    "legal winner thank year wave sausage worth useful legal winner thank yellow",
                    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
                ]
                .iter()
                .map(|w| {
                    let k = gallium_core::multisig::parse_key(&Self::sample_ms_key(w))
                        .expect("key");
                    format!("{}: {}\n", k.fingerprint.to_string().to_uppercase(), k.xpub)
                })
                .collect();
                let file = format!(
                    "# Coldcard Multisig setup file\nName: Family vault\nPolicy: 2 of 3\nDerivation: m/48'/0'/0'/2'\nFormat: P2WSH\n\n{keys}"
                );
                self.ms_paste(&file);
                self.ms_place(0, 3);
                self.ms_place(1, 1);
                if name == "import-ms-where" {
                    d.set_ms_edit(2);
                    d.set_ms_dialog(6);
                }
            }
            "import-ms-file" | "import-ms-no-file" => {
                let keys: Vec<String> = [
                    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                    "legal winner thank year wave sausage worth useful legal winner thank yellow",
                ]
                .iter()
                .map(|w| Self::sample_ms_key(w))
                .collect();
                let found = name == "import-ms-file";
                let text = format!("wsh(sortedmulti(2,{}/<0;1>/*))", keys.join("/<0;1>/*,"));
                let policy =
                    gallium_core::multisig::parse_descriptor(&text, bitcoin::Network::Bitcoin)
                        .expect("sample");
                let files = vec![setupfiles::SetupFile {
                    file: "Family vault.txt".into(),
                    vault: gallium_core::multisig::Imported {
                        policy,
                        name: Some("Family vault".into()),
                    },
                }];
                d.set_ms_dialog(4);
                d.set_ms_from_file(true);
                self.ms_drives_found(vec![SetupDrive {
                    name: "NO NAME".into(),
                    readable: true,
                    files: if found { files } else { Vec::new() },
                    refused: Vec::new(),
                }]);
            }
            "import-shares" => {
                d.set_seed_format(1);
                d.set_passphrase(true);
            }
            "import-key-file" => {
                d.set_seed_format(2);
                self.shot_key_files();
            }
            "new-3-electrum" => d.set_new_format(1),
            "import-electrum" => {
                d.set_seed_format(3);
                d.set_passphrase(true);
            }
            "import-electrum-hex" => {
                d.set_seed_format(3);
                d.set_electrum_words(4);
            }
            "import-electrum-accounts" => {
                d.set_seed_format(3);
                d.set_seed_ok(true);
                // Electrum's segwit test seed.
                let secp = bitcoin::secp256k1::Secp256k1::new();
                let Ok(gallium_core::electrum::Keys::Segwit(k)) = gallium_core::electrum::keys(
                    &secp,
                    "bitter grass shiver impose acquire brush forget axis eager alone wine silver",
                    "",
                    bitcoin::Network::Bitcoin,
                ) else {
                    return;
                };
                let fingerprint = k.fingerprint(&secp).to_string();
                d.set_seed_status(
                    format!("Checked · Electrum segwit seed · fingerprint {fingerprint}").into(),
                );
                d.set_electrum_seed(true);
                self.wiz_electrum = true;
                self.found = lookup::found(vec![gallium_pipe::AccountKey {
                    script_type: "segwit".into(),
                    account: 0,
                    path: "0'".into(),
                    xpub: k.xpub(&secp).map(|x| x.to_string()).unwrap_or_default(),
                    fingerprint,
                    old_mpk: None,
                }]);
                lookup::skip_all(&mut self.found);
                d.set_scan_status("Not looked up (screenshot).".into());
                self.refresh_found();
            }
            "new-ms-key-files" => {
                d.set_name("Family vault".into());
                self.shot_key_files();
                self.ms_changed();
                let a = Self::sample_ms_key(
                    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                );
                let b = Self::sample_ms_key(
                    "legal winner thank year wave sausage worth useful legal winner thank yellow",
                );
                self.ms.push(MsRow {
                    source: 0,
                    own_file: true,
                    key: Some(a),
                    seed: Some(0),
                    status: "Made on the signer".into(),
                    ..Default::default()
                });
                self.ms.push(MsRow {
                    source: 4,
                    file: 1,
                    key: Some(b),
                    seed: Some(0),
                    status: "Unlocked · key file [9a6a2580]".into(),
                    ..Default::default()
                });
                self.ms.push(MsRow {
                    source: 1,
                    status: "Ready · seed [28645006] on the signer".into(),
                    key: Some(Self::sample_ms_key(
                        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
                    )),
                    wallet: Some(MsWallet {
                        file: String::new(),
                        name: "Savings".into(),
                        fps: Vec::new(),
                    }),
                    ..Default::default()
                });
                self.ms_refresh();
                // Not real seeds: nothing to forget.
                for r in &mut self.ms {
                    r.seed = None;
                }
            }
            "import-keys-addresses" => {
                d.set_seed_ok(true);
                d.set_seed_status("2 keys kept on the signer.".into());
                d.set_name("Paper wallets".into());
                let secp = bitcoin::secp256k1::Secp256k1::new();
                let keys: Vec<gallium_pipe::HeldKey> = [[7u8; 32], [9u8; 32]]
                    .iter()
                    .enumerate()
                    .map(|(i, b)| {
                        let sk = bitcoin::secp256k1::SecretKey::from_slice(b).expect("key");
                        let mut k = bitcoin::PrivateKey::new(sk, bitcoin::Network::Bitcoin);
                        k.compressed = i == 0;
                        gallium_pipe::HeldKey {
                            pubkey: k.public_key(&secp).to_string(),
                            compressed: k.compressed,
                        }
                    })
                    .collect();
                self.found = lookup::found_keys(&keys);
                lookup::apply(&mut self.found, &[(0, 0, 0), (2, 4, 120_000), (4, 2, 0)]);
                d.set_scan_status("Looked up 5 addresses: 2 with history.".into());
                self.refresh_found();
            }
            "import-satscard" => {
                let card = SatscardRead {
                    card: "XDXKQ-W6VW6-GEQI3-ATSC2".into(),
                    chain: Chain::Mainnet,
                    active: 2,
                    slots: (0..10)
                        .map(|i| gallium_pipe::SatscardSlot {
                            state: match i {
                                0 | 1 => "unsealed",
                                2 => "sealed",
                                _ => "unused",
                            }
                            .into(),
                            // Made up; no key is known for them.
                            address: if i > 2 {
                                String::new()
                            } else {
                                let hash = [0x51 + 0x2f * i as u8; 20];
                                let v = bitcoin::WitnessVersion::V0;
                                let p = bitcoin::WitnessProgram::new(v, &hash).expect("20 bytes");
                                bitcoin::Address::from_witness_program(p, bitcoin::Network::Bitcoin)
                                    .to_string()
                            },
                        })
                        .collect(),
                };
                d.set_satscard_read(true);
                d.set_satscard_can_unseal(card.can_unseal());
                d.set_satscard_unsealed(card.any_unsealed());
                d.set_satscard_status(card.status().into());
                d.set_satscard_slots(vm(card.rows(Some(&[0, 0, 125_000]), self.unit.get())));
            }
            "import-brain-sweep" | "import-sweep-keys-ready" => {
                d.set_brain_understood(true);
                d.set_seed_ok(true);
                d.set_seed_status("2 keys kept on the signer.".into());
                d.set_sweep_ready(true);
                d.set_sweep_status(
                    "2 coins · 0.00 052 000 BTC (amounts checked against their transactions)"
                        .into(),
                );
                d.set_sweep_rate(30.0);
                d.set_sweep_fee(fmt::sats(5_350).into());
                d.set_sweep_arrives(fmt::amount(46_650, self.unit.get()).into());
                let warnings = self.policy().fee_warnings(30.0, 5_350, 46_650);
                d.set_sweep_warnings(vm(warnings.into_iter().map(SharedString::from).collect()));
                if name == "import-brain-sweep" {
                    d.set_sweep_failed(
                        "Broadcast failed (node.example.org:50002): not connected to the server."
                            .into(),
                    );
                    d.set_other_server("electrum.example.org:50002".into());
                }
            }
            _ => {}
        }
    }

    pub fn shot_watch(&mut self) {
        self.open_watch(true);
        if let Some(d) = &self.watch {
            d.set_name("Cold storage".into());
            d.set_items(
                "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs\n\
                 wpkh([73c5da0a/84h/0h/1h]xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz/<0;1>/*)\n\
                 bc1qdem0rrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
                    .into(),
            );
        }
    }

    /// The ☰ app menu, open.
    pub fn shot_app_menu(&self) {
        self.ui.invoke_show_app_menu();
    }

    /// "+": the start tab next to the open wallets.
    pub fn shot_start_tab(&mut self) {
        self.open_start_tab();
        let files = (1..=3)
            .map(|i| WalletFile {
                file: format!("demo-wallet-{i}-a1b2c{i}.gallium"),
                name: format!("Demo wallet {i}"),
                network: "mainnet".into(),
                demo: true,
                encrypted: i != 2,
                modified: 1_765_000_000 + i * 86_400,
            })
            .collect();
        self.fill_open_dialog(
            "~/Library/Application Support/Gallium/wallets".into(),
            files,
        );
    }

    pub fn shot_leave_start_tab(&mut self) {
        self.leave_start_tab(true);
    }

    /// The start screen: no wallet open, the wallet files listed.
    pub fn shot_start(&mut self) {
        while !self.sessions.is_empty() {
            self.close_session(0);
        }
        let files = [
            ("Everyday", "Mainnet", false),
            ("Family vault", "Mainnet", false),
            ("Faucet coins", "Testnet4", false),
            ("Demo wallet 1", "Mainnet", true),
        ]
        .iter()
        .enumerate()
        .map(|(i, (name, net, demo))| WalletFile {
            file: format!("w{i}.gallium"),
            name: name.to_string(),
            network: net.to_string(),
            demo: *demo,
            encrypted: !demo,
            modified: 1_765_000_000 + i as u64 * 86_400,
        })
        .collect();
        self.fill_open_dialog(
            "~/Library/Application Support/Gallium/wallets".into(),
            files,
        );
    }

    /// The busiest address's transactions.
    pub fn shot_addr_txs(&mut self) {
        let id = self.sessions[0]
            .wallet
            .borrow()
            .addresses()
            .iter()
            .max_by_key(|a| a.tx_count)
            .map(|a| a.id);
        if let Some(id) = id {
            self.open_addr_txs(id);
        }
    }

    pub fn shot_alerts(&mut self) {
        self.open_alerts();
        if let Some(d) = &self.alerts_dialog {
            d.set_selected(0);
        }
    }

    /// An unconfirmed transaction of the first wallet that `mode` can
    /// speed up ("rbf" / "cancel" need a replaceable one, "cpfp" a child).
    fn shot_bumpable(&self, mode: &str) -> Option<String> {
        let w = self.sessions[0].wallet.borrow();
        w.history()
            .iter()
            .rev()
            .find(|s| {
                let o = w.bump_options(&s.txid);
                if mode == "cpfp" { o.cpfp } else { o.replace }
            })
            .map(|s| s.txid.to_string())
    }
    pub fn shot_bump_tx(&mut self) {
        // Something to speed up: the Review shot's draft as an unconfirmed
        // send of ours (unsigned; enough for the screens), and an
        // unconfirmed payment received.
        if let Some(r) = self.review.take() {
            let _ = r.dialog.hide();
            self.sessions[0].wallet.borrow_mut().record_own(
                &r.draft.psbt.unsigned_tx,
                &r.draft.prevouts,
                gallium_chain::demo::now(),
            );
        }
        let spk = {
            let mut w = self.sessions[0].wallet.borrow_mut();
            let kc = w.keychains()[0].id;
            w.reveal(kc, false, 0).map(|id| w.addr(id).spk.clone())
        };
        if let Some(spk) = spk {
            self.chain.borrow_mut().incoming(
                &spk,
                Amount::from_sat(420_000),
                gallium_core::types::ScriptType::P2wpkh,
            );
            self.tick();
        }
        let t = self
            .shot_bumpable("rbf")
            .or_else(|| self.shot_bumpable("cpfp"));
        if let Some(t) = t {
            self.open_tx(&t);
        }
    }
    pub fn shot_bump(&mut self, mode: &str) {
        if let Some(t) = self.shot_bumpable(mode) {
            self.open_bump(0, &t, mode);
        }
    }
    pub fn shot_review(&mut self, to: SharedString) {
        self.ui.global::<WalletUi>().set_send_to(to);
        self.send_pay();
    }

    /// The review's file dialog, a transaction saved.
    pub fn shot_tx_file(&mut self) {
        self.open_tx_file();
        if let Some(d) = &self.tx_file {
            d.set_drives(vm(vec!["COLDCARD".into()]));
            d.set_ok(true);
            d.set_message("Saved gallium-1a2b3c4d.psbt. Eject the drive, sign the file on the device, then bring the drive back and read the signed file here.".into());
        }
    }

    /// The same, for a signed one.
    pub fn shot_tx_file_signed(&mut self) {
        if let Some(d) = &self.tx_file {
            d.set_signed(true);
            d.set_message("Saved gallium-1a2b3c4d.txn. Saving does not send it.".into());
        }
    }

    /// Loading a transaction, one of two files picked.
    pub fn shot_load(&mut self) {
        self.open_cosign();
        if let (Some(d), Some(r)) = (&self.cosign, &self.review) {
            d.set_files(vm(vec![
                "Choose one of 2 files…".into(),
                "gallium-1a2b3c4d.psbt (CARD)".into(),
                "gallium-1a2b3c4d.txn (CARD)".into(),
            ]));
            d.set_file(1);
            d.set_psbt(r.psbt.to_string().into());
        }
    }

    /// The same review, signed and refused by the server.
    pub fn shot_review_failed(&mut self) {
        if let Some(r) = &self.review {
            r.dialog.set_signed(true);
            r.dialog.set_failed(true);
            r.dialog
                .set_other_server("electrum.example.org:50002".into());
            r.dialog.set_error("Broadcast failed (node.example.org:50002): no answer from the server. A server that does not answer may have sent the payment all the same. Trying again is safe: this same payment can only go through once. A new payment could go out as well as this one.".into());
        }
    }

    pub fn shot_tx(&mut self) {
        let txid = self.sessions[0]
            .wallet
            .borrow()
            .history()
            .iter()
            .rev()
            .find(|s| s.kind == gallium_core::wallet::TxKind::Outgoing)
            .map(|s| s.txid.to_string());
        if let Some(t) = txid {
            self.open_tx(&t);
        }
    }

    pub fn shot_many_wallets(&mut self) {
        for i in 2..=8 {
            self.create_wallet(format!("Demo wallet {i}"));
        }
        self.switch_to(0);
        self.ui.global::<WalletUi>().set_tab(2);
    }

    /// As for a multisig, its own setup file compared.
    pub fn shot_test_backup(&mut self) {
        let d = TestBackupDialog::new().expect("dialog");
        d.set_wallet("Family vault".into());
        d.set_threshold(2);
        d.set_drives(vm(vec!["KEYS".into()]));
        d.set_files(vm(vec!["Family vault · 2 of 3 · Family vault.txt".into()]));
        d.set_result(1);
        let _ = d.show();
        self.test_backup = Some((String::new(), d));
    }

    pub fn shot_dialogs(&mut self) {
        self.open_info();
        // As for a multisig, with a microSD card in.
        if let Some(d) = &self.info {
            d.set_descriptor("wsh(sortedmulti(2,[73c5da0a/48'/0'/0'/2']xpub…/<0;1>/*,…))".into());
            d.set_drives(vm(vec!["NO NAME".into()]));
        }
        self.open_message(None);
        self.open_import();
        self.menu("about");
        // As for a multisig just made with two devices, one tested.
        let d = SigningTestDialog::new().expect("dialog");
        d.set_wallet("Family vault".into());
        d.set_fresh(true);
        let row = |device: &str, key: &str, state, status: &str| TestRow {
            device: device.into(),
            key: key.into(),
            state,
            status: status.into(),
            key_file: device == "Key file",
            hw: hw_number(&device.to_lowercase()),
        };
        d.set_threshold(2);
        d.set_devices(true);
        d.set_passed(2);
        d.set_rows(vm(vec![
            row(
                "Key file",
                "28645006",
                2,
                "Tested by the signer when the vault was made.",
            ),
            row("Tangem", "73c5da0a", 2, "It can sign for this wallet."),
            row("Passport", "b8688df1", 0, ""),
        ]));
        let _ = d.show();
        self.signing_test = Some((String::new(), d));
        self.menu("shortcuts");
    }
}

/// The estimate a fee choice stands for, in Settings and on a sweep's
/// buttons: 0 slow, 2 fast, else normal.
fn fee_of(est: &gallium_core::events::FeeEstimates, which: i32) -> f64 {
    match which {
        0 => est.slow,
        2 => est.fast,
        _ => est.normal,
    }
}

#[cfg(all(test, target_os = "linux"))]
mod journeys;

#[cfg(test)]
mod flow_tests {
    use slint::Model as _;

    use super::{FLOW_GROUPS, addr_lines};

    #[test]
    fn flow_shows_whole_addresses() {
        for (addr, flow, receive) in [
            // P2PKH: 34 characters, some 33, at the very least 26.
            ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", vec![5, 4], vec![5, 4]),
            ("1111111111111111111114oLvT2", vec![7], vec![4, 3]),
            // P2SH: 34.
            ("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", vec![5, 4], vec![5, 4]),
            // P2WPKH: 42.
            (
                "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                vec![6, 5],
                vec![6, 5],
            ),
            // P2TR and P2WSH: 62.
            (
                "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
                vec![8, 8],
                vec![6, 5, 5],
            ),
            // The shortest and the longest SegWit allows (BIP 141).
            ("bc1pfeessrawgf", vec![4], vec![4]),
            (
                "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx",
                vec![7, 6, 6],
                vec![5, 5, 5, 4],
            ),
        ] {
            let sizes = |most| -> Vec<usize> {
                let l = addr_lines(addr, most);
                l.iter().map(|l| l.groups.row_count()).collect()
            };
            assert_eq!(sizes(FLOW_GROUPS), flow, "{addr}");
            assert_eq!(sizes(6), receive, "{addr}");
            let l = addr_lines(addr, FLOW_GROUPS);
            let groups: Vec<_> = l.iter().flat_map(|l| l.groups.iter()).collect();
            let all: String = groups.iter().map(|g| g.text.as_str()).collect();
            assert_eq!(all, addr);
            assert!(groups[0].strong && groups[groups.len() - 1].strong);
            assert_eq!(groups.iter().filter(|g| g.strong).count(), 2);
        }
        assert!(addr_lines("", FLOW_GROUPS).is_empty());
    }
}

#[cfg(test)]
mod load_tests {
    use bitcoin::hashes::Hash as _;

    use super::{
        Chain, KEY_FILE_PLACE, MS_DEVICES, MsRow, SatscardRead, Unit, ms_restore, restore_text,
    };

    #[test]
    fn fee_choices() {
        let est = gallium_core::events::FeeEstimates {
            fast: 9.0,
            normal: 4.0,
            slow: 1.5,
        };
        // In the order Settings lists them; anything else is normal.
        assert_eq!(
            [0, 1, 2, 7].map(|i| super::fee_of(&est, i)),
            [1.5, 4.0, 9.0, 4.0]
        );
    }

    #[test]
    fn satscard_slots_listed() {
        let slot = |state: &str, address: &str| gallium_pipe::SatscardSlot {
            state: state.into(),
            address: address.into(),
        };
        let whole = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
        let mut card = SatscardRead {
            card: "AAAAA".into(),
            chain: Chain::Mainnet,
            active: 2,
            slots: vec![
                slot("unsealed", whole),
                slot("sealed", "bc1qw508d6qe___xw7kv8f3t4"),
                slot("sealed", whole),
                slot("unused", ""),
            ],
        };
        // Unused ones are only counted; amounts go to the slots looked up,
        // an address with its middle left out is not one to copy.
        let rows = card.rows(Some(&[5, 7]), Unit::Sat);
        let seen: Vec<_> = rows
            .iter()
            .map(|r| (r.name.as_str(), r.whole, r.unsealed, r.amount.as_str()))
            .collect();
        assert_eq!(
            seen,
            [
                ("Slot 0", true, true, "5 sat"),
                ("Slot 1", false, false, ""),
                ("Slot 2", true, false, "7 sat"),
            ]
        );
        assert_eq!(rows[0].address, whole);
        assert!(
            card.rows(None, Unit::Sat)
                .iter()
                .all(|r| r.amount.is_empty())
        );
        assert!(card.status().ends_with("1 not used yet"));
        card.slots = vec![slot("unused", ""); 2];
        assert!(card.rows(None, Unit::Sat).is_empty());
        assert!(card.status().contains("No slot holds a key yet"));
    }

    #[test]
    fn devices_of_imported_keys() {
        let key = |path: &str| {
            format!(
                "[73c5da0a/{path}]xpub6DkFAXWQ2dHxq2vatrt9qyA3bXYU4ToWQwCHbf5XB2mSTexcHZCeKS1VZYcPoBd5X8yVcbXFHJR9R8UCVpt82VX1VhR28mCyxUFL4r6KFrf"
            )
        };
        let (trezor, tangem) = (key("48h/0h/0h/2h"), key("87h/0h/0h"));
        let on = |k: &str, device| {
            let mut r = MsRow::on_device(k, device);
            r.expected = Some(k.to_string());
            r
        };
        // Each entry of the list is shown where it was picked.
        for d in 0..MS_DEVICES.len() as i32 {
            assert_eq!(on(&trezor, d).place(), 2 + d);
        }
        let file = MsRow {
            source: 4,
            ..Default::default()
        };
        assert_eq!(file.place(), KEY_FILE_PLACE);
        assert_eq!(KEY_FILE_PLACE, 12);
        // Tangem is offered only for a key its cards can sign with.
        assert!(on(&trezor, 1).not_tangem() && !on(&tangem, 5).not_tangem());
        // A device that cannot reach the key is not taken, with the reason.
        let deep = key("48h/0h/0h/2h/0h/0h/0h/0h/0h");
        for d in 0..MS_DEVICES.len() as i32 {
            let r = MsRow::said_on(&deep, d);
            let cannot = ["tangem", "keycard", "tapsigner"].contains(&MS_DEVICES[d as usize]);
            assert_eq!(r.source == 2 && r.status.contains("cannot sign"), cannot);
            assert!(r.key.is_some());
        }
        // Not read: taken as said, also after a check was cancelled.
        let mut r = on(&trezor, 1);
        assert!(r.key.is_some() && r.unread);
        r.key = None;
        r.failed("rejected".into());
        assert!(r.key.is_some() && r.status.contains("rejected"));
        // Found to be the wrong device: a cancelled second check changes
        // nothing.
        let mut r = on(&trezor, 1);
        (r.key, r.unread) = (None, false);
        r.failed("rejected".into());
        assert!(r.key.is_none());
    }

    #[test]
    fn no_export_file_drops_the_key_read_before() {
        let key = "[73c5da0a/48h/0h/0h/2h]xpub6DkFAXWQ2dHxq2vatrt9qyA3bXYU4ToWQwCHbf5XB2mSTexcHZCeKS1VZYcPoBd5X8yVcbXFHJR9R8UCVpt82VX1VhR28mCyxUFL4r6KFrf";
        // A key of a new wallet, read once.
        let mut r = MsRow {
            source: 3,
            key: Some(key.into()),
            ..Default::default()
        };
        r.no_export("no file".into());
        assert!(r.key.is_none() && r.status == "No file.");
        // An imported one, never read: taken as said, as before.
        let mut r = MsRow::on_device(key, 8);
        r.expected = Some(key.into());
        r.no_export("no file".into());
        assert_eq!(r.key.as_deref(), Some(key));
    }

    #[test]
    fn what_brings_each_multisig_key_back() {
        let row = |source, own_file| MsRow {
            source,
            own_file,
            device: 1,
            ..Default::default()
        };
        assert_eq!(ms_restore(0, &row(0, false)), "Key 1: its seed words.");
        let with_passphrase = MsRow {
            passphrase: true,
            ..row(1, false)
        };
        assert!(ms_restore(0, &with_passphrase).contains("words and passphrase"));
        assert!(ms_restore(0, &row(0, true)).contains("key file"));
        assert!(ms_restore(1, &row(3, false)).contains("your Trezor"));
        assert!(ms_restore(2, &row(2, false)).contains("elsewhere"));
        assert_eq!(restore_text(&["a".into(), "\tb".into()]), "• a\n      – b");
    }

    #[test]
    fn pasted_transactions() {
        use bitcoin::{OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
        let mut tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([1; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: bitcoin::Amount::from_sat(1000),
                script_pubkey: ScriptBuf::new_op_return([0u8; 4]),
            }],
        };
        let p = bitcoin::Psbt::from_unsigned_tx(tx.clone()).unwrap();
        // PSBT: base64 and hex.
        assert_eq!(
            gallium_core::device::parse_tx_text(&p.to_string()).unwrap(),
            p
        );
        let hex: String = p.serialize().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(gallium_core::device::parse_tx_text(&hex).unwrap(), p);
        // A signed raw transaction: its witness becomes the final one.
        tx.input[0].witness = Witness::from_slice(&[vec![1u8; 71], vec![2u8; 33]]);
        let raw = bitcoin::consensus::encode::serialize_hex(&tx);
        let q = gallium_core::device::parse_tx_text(&raw).unwrap();
        assert_eq!(q.unsigned_tx.compute_txid(), tx.compute_txid());
        assert_eq!(
            q.inputs[0].final_script_witness,
            Some(tx.input[0].witness.clone())
        );
        assert!(gallium_core::device::parse_tx_text("hello").is_err());
    }
}
