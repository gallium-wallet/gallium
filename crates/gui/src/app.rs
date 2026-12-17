//! The controller: owns the open wallets and the shared demo chain, fills the
//! Slint properties and handles every callback.

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};
use std::str::FromStr;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::{Duration, Instant};

use bitcoin::bip32::DerivationPath;
use bitcoin::{Address, Amount, OutPoint, Txid};
use illidium_chain::ChainSource;
use illidium_chain::demo::{DemoChain, DemoClient, GenTx, generate_history};
use illidium_core::builder::{CoinChoice, Draft, Recipient, SendPolicy, SendRequest};
use illidium_core::keys::KeychainId;
use illidium_core::message::verify_message;
use illidium_core::sign::SoftwareSigner;
use illidium_core::types::{Chain, CompartmentId, ScriptType};
use illidium_core::wallet::{AddrId, Flow, Owner, Wallet};
use slint::{ComponentHandle, ModelRc, SharedString, Timer, TimerMode, VecModel};

use crate::fmt::{self, Unit};
use crate::models::{AddrKind, AddrModel, CoinsModel, HistoryModel, Shared};
use crate::settings::{Server, Settings};
use crate::vault::Vault;
use crate::{
    AboutDialog, AddrGroup, AddrLine, AlertsDialog, Choice, CompRow, DemoWindow, Field, FlowCard,
    ImportKeysDialog, MainWindow, MessageDialog, NewWalletDialog, OpenWalletDialog, PasswordDialog,
    RecvRow, ReviewDialog, ServerRow, SettingsDialog, TxDialog, UnlockDialog, WalletFileRow,
    WalletInfoDialog, WalletTab, WalletUi, qr,
};
use illidium_core::persist::WalletData;
use illidium_core::secrets::Secrets;
use illidium_store::{KdfParams, Key32};
use std::path::PathBuf;

const TAB_HISTORY: i32 = 0;
const TAB_SEND: i32 = 1;
const TAB_RECEIVE: i32 = 2;
const TAB_COINS: i32 = 4;

/// Chain backend tag for saved transaction caches.
const BACKEND: &str = "demo";
/// Seconds between autosaves of a changed wallet.
const AUTOSAVE_SECS: u64 = 5;

/// A wallet ready to open: public data (or the wallet), file key, vault.
type Opened<T> = Result<(T, Option<Key32>, Vault), String>;

/// Slow work (Argon2 key derivation, decryption) done off the UI thread.
enum Job {
    Create {
        rx: Receiver<Opened<Wallet>>,
    },
    Open {
        path: PathBuf,
        rx: Receiver<Opened<WalletData>>,
    },
    Rekey {
        session: PathBuf,
        rx: Receiver<Result<(Option<Key32>, Vault), String>>,
    },
    Unlock {
        op: Op,
        session: PathBuf,
        rx: Receiver<Result<(Secrets, Key32), String>>,
    },
}

/// Operations that need the wallet's secrets.
#[derive(Clone, Copy, Debug)]
enum Op {
    SignReview,
    SignMessage,
    ShowSeed,
    AddAccount { custom: bool },
    ImportKeys,
}

impl Op {
    fn reason(self) -> &'static str {
        match self {
            Op::SignReview => "Enter the password to sign this transaction.",
            Op::SignMessage => "Enter the password to sign the message.",
            Op::ShowSeed => "Enter the password to show the seed words.",
            Op::AddAccount { .. } => {
                "Enter the password to add an account (its public key is derived from the master key)."
            }
            Op::ImportKeys => {
                "Enter the password to store the imported keys in the wallet's vault."
            }
        }
    }
}

/// Order of the script-type combo boxes in the demo window.
const TYPES: [ScriptType; 4] = ScriptType::ALL;

fn vm<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(v))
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
            send_error: g.get_send_error(),
            comp_selected: g.get_comp_selected(),
            comp_new_name: g.get_comp_new_name(),
            comp_rename_text: g.get_comp_rename_text(),
        }
    }

    fn load(&self, g: &WalletUi) {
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
        g.set_send_error(self.send_error.clone());
        g.set_comp_selected(self.comp_selected);
        g.set_comp_new_name(self.comp_new_name.clone());
        g.set_comp_rename_text(self.comp_rename_text.clone());
    }
}

struct Session {
    wallet: Shared<Wallet>,
    client: DemoClient,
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
    /// Wallet file and, if encrypted, the derived key (wiped on drop).
    path: PathBuf,
    key: Option<Key32>,
    /// The wallet's secrets: open (encrypted in memory) or locked.
    vault: Vault,
    saved_version: u64,
    last_save: Instant,
}

impl Session {
    fn new(
        wallet: Wallet,
        chain: Rc<RefCell<DemoChain>>,
        unit: Rc<Cell<Unit>>,
        path: PathBuf,
        key: Option<Key32>,
        vault: Vault,
    ) -> Self {
        let recv_kcs = wallet
            .keychains()
            .iter()
            .filter(|k| k.is_account())
            .map(|k| k.id)
            .collect();
        let wallet = Rc::new(RefCell::new(wallet));
        Session {
            client: DemoClient::new(chain),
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
            path,
            key,
            vault,
            saved_version: 0,
            last_save: Instant::now(),
        }
    }

    /// Writes the wallet file (encrypted with the session key, if any).
    fn save(&mut self) -> Result<(), String> {
        let (mut data, version) = {
            let w = self.wallet.borrow();
            (w.snapshot(BACKEND), w.version())
        };
        data.vault = Some(self.vault.file_data()?);
        illidium_store::save(&self.path, &data, self.key.as_ref()).map_err(|e| e.to_string())?;
        self.saved_version = version;
        self.last_save = Instant::now();
        Ok(())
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
}

struct Review {
    dialog: ReviewDialog,
    draft: Draft,
    session: usize,
}

struct Generation {
    rx: Receiver<Vec<GenTx>>,
    count: usize,
    started: Instant,
}

pub struct App {
    me: Weak<RefCell<App>>,
    ui: MainWindow,
    chain: Rc<RefCell<DemoChain>>,
    sessions: Vec<Session>,
    active: usize,
    unit: Rc<Cell<Unit>>,
    clipboard: Option<arboard::Clipboard>,
    demo: Option<DemoWindow>,
    generation: Option<Generation>,
    review: Option<Review>,
    tx_dialogs: Vec<TxDialog>,
    message: Option<MessageDialog>,
    info: Option<WalletInfoDialog>,
    import: Option<ImportKeysDialog>,
    about: Option<AboutDialog>,
    settings: Settings,
    settings_dialog: Option<SettingsDialog>,
    alerts_dialog: Option<AlertsDialog>,
    /// A `bitcoin:` link just applied to the Send form: (address, note).
    uri_note: RefCell<Option<(String, String)>>,
    job: Option<Job>,
    new_dialog: Option<NewWalletDialog>,
    open_dialog: Option<(OpenWalletDialog, Vec<PathBuf>)>,
    password_dialog: Option<PasswordDialog>,
    unlock_dialog: Option<UnlockDialog>,
}

pub fn run(demo: bool) -> Result<(), slint::PlatformError> {
    let (app, ui, _timer) = start(demo, false)?;
    let weak = Rc::downgrade(&app);
    ui.window().on_close_requested(move || {
        if let Some(a) = weak.upgrade() {
            a.borrow_mut().save_all();
        }
        let _ = slint::quit_event_loop();
        slint::CloseRequestResponse::HideWindow
    });
    slint::run_event_loop()?;
    Ok(())
}

/// Creates the main window and controller and shows the window.
/// `shot`: headless screenshots; starts with one fresh wallet, no dialogs.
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
            demo: None,
            generation: None,
            review: None,
            tx_dialogs: Vec::new(),
            message: None,
            info: None,
            import: None,
            about: None,
            settings: settings.clone(),
            settings_dialog: None,
            alerts_dialog: None,
            uri_note: RefCell::new(None),
            job: None,
            new_dialog: None,
            open_dialog: None,
            password_dialog: None,
            unlock_dialog: None,
        })
    });
    let weak = Rc::downgrade(&app);
    wire(&ui, &weak);
    {
        let mut a = app.borrow_mut();
        if shot {
            a.create_wallet("Demo wallet 1".into());
        } else {
            a.reopen_last();
        }
        if demo {
            a.open_demo();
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
    ui.on_select_wallet(with_app!(weak, |a, i: i32| a.switch_to(i as usize)));
    ui.on_close_wallet(with_app!(weak, |a, i: i32| a.close_session(i as usize)));

    let g = ui.global::<WalletUi>();
    g.on_copy(with_app!(weak, |a, text: SharedString| a.copy(text.as_str())));

    // History.
    g.on_history_filter_changed(with_app!(weak, |a| a.refresh_history()));
    g.on_open_tx(with_app!(weak, |a, txid: SharedString| a.open_tx(txid.as_str())));

    // Coins.
    g.on_coins_filter_changed(with_app!(weak, |a| a.refresh_coins()));
    g.on_coin_toggle(with_app!(weak, |a, key: SharedString| {
        if let (Some(s), Ok(op)) = (a.sessions.get(a.active), OutPoint::from_str(key.as_str())) {
            s.coins.toggle(op);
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
    g.on_addr_select(with_app!(weak, |a, id: i32| {
        a.ui.global::<WalletUi>().set_addr_selected_id(id);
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
        if let Some(s) = a.sessions.get_mut(a.active) {
            s.recv_current = None;
        }
        a.refresh_receive();
    }));
    g.on_recv_new(with_app!(weak, |a| a.recv_new()));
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
    g.on_comp_action(with_app!(weak, |a, id: i32, action: SharedString| a
        .comp_action(id as CompartmentId, action.as_str())));
}

impl App {
    fn session(&self) -> Option<&Session> {
        self.sessions.get(self.active)
    }

    fn copy(&mut self, text: &str) {
        if let Some(c) = &mut self.clipboard {
            let _ = c.set_text(text.to_string());
        }
    }

    fn menu(&mut self, id: &str) {
        match id {
            "new-demo" => self.open_new_dialog(),
            "open" => self.open_open_dialog(None, ""),
            "password" => self.open_password_dialog(),
            "lock" => {
                if let Some(s) = self.sessions.get_mut(self.active) {
                    s.vault.lock();
                }
                self.refresh();
            }
            "close" => self.close_session(self.active),
            "quit" => {
                self.save_all();
                let _ = slint::quit_event_loop();
            }
            "info" => self.open_info(),
            "import" => self.open_import(),
            "message" => self.open_message(None),
            "demo" => self.open_demo(),
            "settings" => self.open_settings(),
            "alerts" => self.open_alerts(),
            "about" => {
                let d = self
                    .about
                    .get_or_insert_with(|| AboutDialog::new().expect("dialog"));
                let _ = d.show();
            }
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
        self.demo_follow_active();
    }

    /// The demo controls act on the wallet whose tab is active.
    fn demo_follow_active(&self) {
        if let Some(d) = &self.demo {
            d.set_wallet(self.active as i32);
            d.set_compartment(0);
        }
        self.refresh_demo_wallets();
    }

    /// Form state for a new wallet tab, from the settings.
    fn fresh_ui_state(&self) -> UiState {
        UiState {
            send_rbf: self.settings.rbf,
            send_fee_rate: self.preset_fee_rate(),
            ..UiState::default()
        }
    }

    fn preset_fee_rate(&self) -> f32 {
        let est = self.chain.borrow().fee_estimates();
        (match self.settings.fee_preset {
            0 => est.slow,
            2 => est.fast,
            _ => est.normal,
        }) as f32
    }

    fn policy(&self) -> SendPolicy {
        SendPolicy {
            spend_unconfirmed: self.settings.spend_unconfirmed,
            warn_fee_rate: self.settings.warn_fee_rate,
            warn_fee_percent: self.settings.warn_fee_percent,
        }
    }

    /// Adds an open wallet as a new tab and makes it active.
    fn add_session(&mut self, w: Wallet, path: PathBuf, key: Option<Key32>, vault: Vault) {
        let g = self.ui.global::<WalletUi>();
        if let Some(s) = self.sessions.get_mut(self.active) {
            s.ui = UiState::save(&g);
        }
        // A reopened wallet's history becomes part of the demo chain, so its
        // coins exist there and can be spent.
        {
            let txs: Vec<_> = w.transactions().map(|(t, h)| (t.clone(), h)).collect();
            if !txs.is_empty() {
                self.chain.borrow_mut().adopt(txs, w.tip());
            }
        }
        let mut s = Session::new(w, self.chain.clone(), self.unit.clone(), path, key, vault);
        s.saved_version = s.wallet.borrow().version();
        self.sessions.push(s);
        self.active = self.sessions.len() - 1;
        self.fresh_ui_state().load(&g);
        self.sessions[self.active].sync();
        self.remember_open_wallets();
        self.refresh();
        self.demo_follow_active();
    }

    /// A new demo wallet (random seed) and its vault. Slow with a password
    /// (Argon2 twice: file key and vault key), so it runs off the UI thread.
    fn new_wallet(
        name: String,
        dust: u64,
        password: Option<&str>,
        keep_unlocked: bool,
    ) -> Opened<Wallet> {
        let (mut w, secrets) = Wallet::demo(Chain::Mainnet);
        w.name = name;
        w.dust_threshold = Amount::from_sat(dust);
        let file_key = match password {
            Some(pw) => Some(Key32::new(pw, KdfParams::STRONG).map_err(|e| e.to_string())?),
            None => None,
        };
        let vault = Vault::for_new(&secrets, w.network(), password, keep_unlocked)?;
        Ok((w, file_key, vault))
    }

    /// Saves and opens a newly created wallet.
    fn finish_create(&mut self, w: Wallet, key: Option<Key32>, vault: Vault) {
        let path = new_wallet_path(&w.name);
        let mut data = w.snapshot(BACKEND);
        let saved = vault.file_data().and_then(|v| {
            data.vault = Some(v);
            illidium_store::save(&path, &data, key.as_ref()).map_err(|e| e.to_string())
        });
        if let Err(e) = saved {
            if let Some(d) = &self.new_dialog {
                d.set_busy(false);
                d.set_message(format!("Could not save the wallet: {e}").into());
            }
            return;
        }
        if let Some(d) = self.new_dialog.take() {
            let _ = d.hide();
        }
        self.add_session(w, path, key, vault);
    }

    /// Creates an unencrypted wallet right away.
    fn create_wallet(&mut self, name: String) {
        match App::new_wallet(name, self.settings.dust_threshold, None, true) {
            Ok((w, k, v)) => self.finish_create(w, k, v),
            Err(e) => eprintln!("illidium: {e}"),
        }
    }

    fn open_new_dialog(&mut self) {
        let d = NewWalletDialog::new().expect("dialog");
        let n = illidium_store::list(&crate::settings::wallets_dir()).len() + 1;
        d.set_name(format!("Demo wallet {n}").into());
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

    fn new_dialog_create(&mut self) {
        let Some(d) = &self.new_dialog else { return };
        if self.job.is_some() {
            return;
        }
        let name = d.get_name().trim().to_string();
        let pw = zeroize::Zeroizing::new(d.get_password().to_string());
        if name.is_empty() || pw.as_str() != d.get_confirm().as_str() {
            return;
        }
        if pw.is_empty() {
            self.create_wallet(name);
            return;
        }
        d.set_busy(true);
        d.set_message("".into());
        let (tx, rx) = channel();
        let dust = self.settings.dust_threshold;
        let keep = self.settings.unlock_mode == 1;
        std::thread::spawn(move || {
            let _ = tx.send(App::new_wallet(name, dust, Some(pw.as_str()), keep));
        });
        self.job = Some(Job::Create { rx });
    }

    fn open_open_dialog(&mut self, preselect: Option<&PathBuf>, message: &str) {
        let dir = crate::settings::wallets_dir();
        let files = illidium_store::list(&dir);
        let rows: Vec<WalletFileRow> = files
            .iter()
            .map(|(p, h, t)| WalletFileRow {
                name: h.name.as_str().into(),
                network: h.network.as_str().into(),
                demo: h.demo,
                encrypted: h.encryption.is_some(),
                modified: t
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| fmt::date(d.as_secs()))
                    .unwrap_or_default()
                    .into(),
                file: p.display().to_string().into(),
                is_open: self.sessions.iter().any(|s| &s.path == p),
            })
            .collect();
        let paths: Vec<PathBuf> = files.into_iter().map(|(p, _, _)| p).collect();
        let d = OpenWalletDialog::new().expect("dialog");
        d.set_wallets(vm(rows));
        d.set_folder(dir.display().to_string().into());
        d.set_message(message.into());
        let sel = preselect
            .and_then(|p| paths.iter().position(|q| q == p))
            .or_else(|| (!paths.is_empty()).then_some(0));
        d.set_selected(sel.map(|i| i as i32).unwrap_or(-1));
        d.on_open(with_app!(self.me, |a| a.open_dialog_open()));
        let weak = d.as_weak();
        d.on_dismiss(move || {
            if let Some(d) = weak.upgrade() {
                let _ = d.hide();
            }
        });
        let _ = d.show();
        self.open_dialog = Some((d, paths));
    }

    fn open_dialog_open(&mut self) {
        let Some((d, paths)) = &self.open_dialog else {
            return;
        };
        if self.job.is_some() {
            return;
        }
        let Some(path) = paths.get(d.get_selected().max(0) as usize).cloned() else {
            return;
        };
        if self.sessions.iter().any(|s| s.path == path) {
            return;
        }
        let pw = zeroize::Zeroizing::new(d.get_password().to_string());
        d.set_busy(true);
        d.set_message("".into());
        let (tx, rx) = channel();
        let file = path.clone();
        let keep = self.settings.unlock_mode == 1;
        std::thread::spawn(move || {
            let pw = (!pw.is_empty()).then_some(pw.as_str());
            let r = illidium_store::load(&file, pw)
                .map_err(|e| e.to_string())
                .and_then(|(mut d, k)| {
                    let v = Vault::from_file(&mut d, pw, keep)?;
                    Ok((d, k, v))
                });
            let _ = tx.send(r);
        });
        self.job = Some(Job::Open { path, rx });
    }

    /// Opens a loaded wallet file.
    fn finish_open(
        &mut self,
        path: PathBuf,
        data: WalletData,
        key: Option<Key32>,
        vault: Vault,
    ) -> Result<(), String> {
        let (w, _migrated) = Wallet::restore(&data, BACKEND).map_err(|e| e.to_string())?;
        self.add_session(w, path, key, vault);
        Ok(())
    }

    /// Reopens the wallets that were open when the app was last closed.
    /// Encrypted ones wait for their password in the Open dialog.
    fn reopen_last(&mut self) {
        let mut locked = Vec::new();
        for p in self.settings.open_wallets.clone() {
            let path = PathBuf::from(&p);
            let r = illidium_store::peek(&path)
                .map_err(|e| e.to_string())
                .and_then(|h| {
                    if h.encryption.is_some() {
                        locked.push((path.clone(), h.name));
                        return Ok(());
                    }
                    let (mut d, k) =
                        illidium_store::load(&path, None).map_err(|e| e.to_string())?;
                    let v = Vault::from_file(&mut d, None, false)?;
                    self.finish_open(path.clone(), d, k, v)
                });
            if let Err(e) = r {
                eprintln!("illidium: cannot reopen {p}: {e}");
            }
        }
        // Keep locked wallets in the list until they are unlocked or the app closes.
        let mut remembered: Vec<String> = self
            .sessions
            .iter()
            .map(|s| s.path.display().to_string())
            .collect();
        remembered.extend(locked.iter().map(|(p, _)| p.display().to_string()));
        self.settings.open_wallets = remembered;
        if let Some((path, name)) = locked.first() {
            let more = match locked.len() {
                1 => String::new(),
                n => format!(" {n} encrypted wallets were open; unlock them one by one."),
            };
            let msg = format!("Enter the password for \"{name}\".{more}");
            self.open_open_dialog(Some(&path.clone()), &msg);
        } else if self.sessions.is_empty() {
            self.open_new_dialog();
        }
    }

    fn remember_open_wallets(&mut self) {
        self.settings.open_wallets = self
            .sessions
            .iter()
            .map(|s| s.path.display().to_string())
            .collect();
        let _ = self.settings.save();
    }

    fn save_all(&mut self) {
        for s in &mut self.sessions {
            if s.dirty()
                && let Err(e) = s.save()
            {
                eprintln!("illidium: saving {}: {e}", s.path.display());
            }
        }
    }

    fn open_password_dialog(&mut self) {
        let Some(s) = self.session() else { return };
        let d = PasswordDialog::new().expect("dialog");
        d.set_wallet_name(s.wallet.borrow().name.as_str().into());
        d.set_encrypted(s.key.is_some());
        d.on_apply(with_app!(self.me, |a| a.password_apply()));
        let weak = d.as_weak();
        d.on_dismiss(move || {
            if let Some(d) = weak.upgrade() {
                let _ = d.hide();
            }
        });
        let _ = d.show();
        self.password_dialog = Some(d);
    }

    fn password_apply(&mut self) {
        let (Some(d), Some(s)) = (&self.password_dialog, self.sessions.get(self.active)) else {
            return;
        };
        if self.job.is_some() {
            return;
        }
        let new = zeroize::Zeroizing::new(d.get_password().to_string());
        if new.as_str() != d.get_confirm().as_str() {
            return;
        }
        let current = zeroize::Zeroizing::new(d.get_current().to_string());
        let encrypted = s.key.is_some();
        // The secrets: from memory if open, else from the vault with the
        // current password (in the thread).
        let open_secrets = match s.vault.unlocked() {
            Some(Ok(x)) => Some(x.to_data(s.wallet.borrow().network())),
            _ => None,
        };
        let sealed = s.vault.sealed_form().cloned();
        let net = s.wallet.borrow().network();
        let keep = self.settings.unlock_mode == 1;
        let path = s.path.clone();
        d.set_busy(true);
        d.set_message("".into());
        let (tx, rx) = channel();
        let file = path.clone();
        std::thread::spawn(move || {
            let r = (|| {
                // The current password must open the file as it is on disk.
                if encrypted {
                    illidium_store::load(&file, Some(current.as_str()))
                        .map_err(|e| format!("Current password: {e}"))?;
                }
                let sd = match (open_secrets, sealed) {
                    (Some(sd), _) => sd,
                    (None, Some(sv)) => illidium_store::open_vault(&sv, &current)
                        .map_err(|e| format!("Current password: {e}"))?
                        .0
                        .to_data(net),
                    (None, None) => return Err("no secrets to protect".to_string()),
                };
                let secrets = Secrets::from_data(&sd)?;
                if new.is_empty() {
                    Ok((None, Vault::for_new(&secrets, net, None, true)?))
                } else {
                    let file_key =
                        Key32::new(&new, KdfParams::STRONG).map_err(|e| e.to_string())?;
                    Ok((
                        Some(file_key),
                        Vault::for_new(&secrets, net, Some(new.as_str()), keep)?,
                    ))
                }
            })();
            let _ = tx.send(r);
        });
        self.job = Some(Job::Rekey { session: path, rx });
    }

    // ------------------------------------------------------------ secrets

    /// Runs `op` with the secrets of session `idx`: right away if its vault
    /// is open, else after asking for the password.
    fn with_secrets(&mut self, idx: usize, op: Op) {
        let Some(s) = self.sessions.get(idx) else {
            return;
        };
        match s.vault.unlocked() {
            Some(Ok(secrets)) => self.run_op(idx, op, secrets, None),
            Some(Err(e)) => eprintln!("illidium: vault: {e}"),
            None => self.open_unlock_dialog(idx, op),
        }
    }

    fn open_unlock_dialog(&mut self, idx: usize, op: Op) {
        let Some(s) = self.sessions.get(idx) else {
            return;
        };
        let d = UnlockDialog::new().expect("dialog");
        d.set_wallet_name(s.wallet.borrow().name.as_str().into());
        d.set_reason(op.reason().into());
        let path = s.path.clone();
        d.on_unlock(with_app!(self.me, |a| a.unlock_submit(op, path.clone())));
        let weak = d.as_weak();
        d.on_dismiss(move || {
            if let Some(d) = weak.upgrade() {
                let _ = d.hide();
            }
        });
        let _ = d.show();
        self.unlock_dialog = Some(d);
    }

    fn unlock_submit(&mut self, op: Op, path: PathBuf) {
        let Some(d) = &self.unlock_dialog else { return };
        if self.job.is_some() {
            return;
        }
        let Some(sealed) = self
            .sessions
            .iter()
            .find(|s| s.path == path)
            .and_then(|s| s.vault.sealed_form().cloned())
        else {
            return;
        };
        let pw = zeroize::Zeroizing::new(d.get_password().to_string());
        d.set_busy(true);
        d.set_message("".into());
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let r = illidium_store::open_vault(&sealed, &pw).map_err(|e| e.to_string());
            let _ = tx.send(r);
        });
        self.job = Some(Job::Unlock {
            op,
            session: path,
            rx,
        });
    }

    /// Performs an operation with unlocked secrets; they are dropped (wiped)
    /// when this returns. `key`: the vault key if it was just derived.
    fn run_op(&mut self, idx: usize, op: Op, mut secrets: Secrets, key: Option<Key32>) {
        match op {
            Op::SignReview => self.do_review_sign(&secrets),
            Op::SignMessage => self.do_message_sign(&secrets),
            Op::ShowSeed => {
                if let Some(d) = &self.info {
                    let words: Vec<SharedString> = secrets
                        .mnemonic
                        .as_ref()
                        .map(|m| m.split_whitespace().map(SharedString::from).collect())
                        .unwrap_or_default();
                    d.set_seed_words(vm(words));
                    d.set_seed_shown(true);
                }
            }
            Op::AddAccount { custom } => self.do_info_add(custom, &secrets),
            Op::ImportKeys => {
                if self.do_import_keys(&mut secrets)
                    && let Some(s) = self.sessions.get_mut(idx)
                {
                    let sd = secrets.to_data(s.wallet.borrow().network());
                    if let Err(e) = s.vault.update(&sd, key.as_ref()).and_then(|_| s.save()) {
                        eprintln!("illidium: storing imported keys: {e}");
                    }
                }
            }
        }
    }

    /// Finishes background jobs.
    fn poll_job(&mut self) {
        let Some(job) = self.job.take() else { return };
        match job {
            Job::Create { rx } => match rx.try_recv() {
                Ok(Ok((w, key, vault))) => self.finish_create(w, key, vault),
                Ok(Err(e)) => {
                    if let Some(d) = &self.new_dialog {
                        d.set_busy(false);
                        d.set_message(e.into());
                    }
                }
                Err(TryRecvError::Empty) => self.job = Some(Job::Create { rx }),
                Err(TryRecvError::Disconnected) => {}
            },
            Job::Open { path, rx } => match rx.try_recv() {
                Ok(r) => {
                    let r = r.and_then(|(d, k, v)| self.finish_open(path.clone(), d, k, v));
                    let Some((d, _)) = &self.open_dialog else {
                        return;
                    };
                    d.set_busy(false);
                    match r {
                        Ok(()) => {
                            let _ = d.hide();
                            self.open_dialog = None;
                            // Encrypted wallets from last time still locked: next one.
                            let next = self
                                .settings
                                .open_wallets
                                .iter()
                                .map(PathBuf::from)
                                .find(|p| !self.sessions.iter().any(|s| &s.path == p));
                            if let Some(p) = next
                                && let Ok(h) = illidium_store::peek(&p)
                            {
                                let msg = format!("Enter the password for \"{}\".", h.name);
                                self.open_open_dialog(Some(&p), &msg);
                            }
                        }
                        Err(e) => d.set_message(e.into()),
                    }
                }
                Err(TryRecvError::Empty) => self.job = Some(Job::Open { path, rx }),
                Err(TryRecvError::Disconnected) => {}
            },
            Job::Rekey { session, rx } => match rx.try_recv() {
                Ok(r) => {
                    let msg = match r {
                        Ok((key, vault)) => {
                            match self.sessions.iter_mut().find(|s| s.path == session) {
                                Some(s) => {
                                    s.key = key;
                                    s.vault = vault;
                                    s.save().err()
                                }
                                None => None,
                            }
                        }
                        Err(e) => Some(e),
                    };
                    if let Some(d) = &self.password_dialog {
                        d.set_busy(false);
                        match msg {
                            None => {
                                let _ = d.hide();
                            }
                            Some(e) => d.set_message(e.into()),
                        }
                    }
                    self.refresh();
                }
                Err(TryRecvError::Empty) => self.job = Some(Job::Rekey { session, rx }),
                Err(TryRecvError::Disconnected) => {}
            },
            Job::Unlock { op, session, rx } => match rx.try_recv() {
                Ok(Ok((secrets, key))) => {
                    if let Some(d) = self.unlock_dialog.take() {
                        let _ = d.hide();
                    }
                    let Some(idx) = self.sessions.iter().position(|s| s.path == session) else {
                        return;
                    };
                    if self.settings.unlock_mode == 1 {
                        let s = &mut self.sessions[idx];
                        let net = s.wallet.borrow().network();
                        if let Err(e) = s.vault.keep_unlocked(&secrets, key.clone(), net) {
                            eprintln!("illidium: {e}");
                        }
                    }
                    self.run_op(idx, op, secrets, Some(key));
                    self.refresh();
                }
                Ok(Err(e)) => {
                    if let Some(d) = &self.unlock_dialog {
                        d.set_busy(false);
                        d.set_message(e.into());
                    }
                }
                Err(TryRecvError::Empty) => self.job = Some(Job::Unlock { op, session, rx }),
                Err(TryRecvError::Disconnected) => {}
            },
        }
    }

    fn close_session(&mut self, i: usize) {
        if i >= self.sessions.len() {
            return;
        }
        if let Err(e) = self.sessions[i].save() {
            eprintln!("illidium: saving before close: {e}");
        }
        self.sessions.remove(i);
        self.remember_open_wallets();
        if let Some(r) = &self.review
            && r.session == i
        {
            let _ = r.dialog.hide();
            self.review = None;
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
        self.refresh_demo_wallets();
    }

    fn tick(&mut self) {
        if let Some(g) = &self.generation {
            match g.rx.try_recv() {
                Ok(txs) => {
                    let msg = format!(
                        "Generated {} transactions in {:.1}s.",
                        g.count,
                        g.started.elapsed().as_secs_f32()
                    );
                    self.chain.borrow_mut().inject_history(txs);
                    self.generation = None;
                    if let Some(d) = &self.demo {
                        d.set_generating(false);
                        d.set_message(msg.into());
                    }
                }
                Err(TryRecvError::Empty) => {
                    if let Some(d) = &self.demo {
                        d.set_generating_text(
                            format!(
                                "Generating {} transactions… {:.0}s",
                                g.count,
                                g.started.elapsed().as_secs_f32()
                            )
                            .into(),
                        );
                    }
                }
                Err(TryRecvError::Disconnected) => {
                    self.generation = None;
                    if let Some(d) = &self.demo {
                        d.set_generating(false);
                    }
                }
            }
        }
        self.poll_job();
        for s in &mut self.sessions {
            s.sync();
            if s.dirty() && s.last_save.elapsed() >= Duration::from_secs(AUTOSAVE_SECS) {
                if let Err(e) = s.save() {
                    eprintln!("illidium: autosave {}: {e}", s.path.display());
                }
                // Retry later even after an error, not on every tick.
                s.last_save = Instant::now();
            }
        }
        if let Some(s) = self.session()
            && s.wallet.borrow().version() != s.seen_version
        {
            self.refresh();
        }
        self.refresh_status();
        self.refresh_demo_info();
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
                    lock: if !s.vault.encrypted() {
                        "".into()
                    } else if s.vault.locked() {
                        "🔒".into()
                    } else {
                        "🔓".into()
                    },
                }
            })
            .collect();
        self.ui.set_wallets(vm(tabs));
        self.ui.set_active(self.active as i32);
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
            1 => AddrKind::Receiving,
            2 => AddrKind::Change,
            _ => AddrKind::All,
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
        self.refresh_addr_selection(false);
    }

    fn refresh_addr_selection(&self, load_label: bool) {
        let Some(s) = self.session() else { return };
        let g = self.ui.global::<WalletUi>();
        let id = g.get_addr_selected_id();
        let w = s.wallet.borrow();
        if id < 0 || id as usize >= w.addresses().len() {
            g.set_addr_selected_id(-1);
            return;
        }
        let a = w.addr(id as usize);
        let kc = &w.keychains()[a.keychain as usize];
        g.set_addr_selected_text(a.address.to_string().into());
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
        g.set_recv_types(vm(s
            .recv_kcs
            .iter()
            .map(|&k| {
                let k = &w.keychains()[k as usize];
                SharedString::from(format!("{}  ·  {}", k.name, k.origin()))
            })
            .collect()));
        g.set_recv_current_id(s.recv_current.map(|i| i as i32).unwrap_or(-1));
        match s.recv_current {
            Some(id) => {
                let a = w.addr(id);
                let addr = a.address.to_string();
                g.set_recv_has_address(true);
                g.set_recv_address(addr.as_str().into());
                let groups: Vec<AddrGroup> = fmt::groups(&addr)
                    .into_iter()
                    .map(|(text, strong)| AddrGroup {
                        text: text.into(),
                        strong,
                    })
                    .collect();
                g.set_recv_lines(vm(groups
                    .chunks(6)
                    .map(|c| AddrLine {
                        groups: vm(c.to_vec()),
                    })
                    .collect()));
                let comp = w
                    .compartment(a.compartment)
                    .map(|c| c.name.as_str())
                    .unwrap_or("?");
                let path = w.keychains()[a.keychain as usize]
                    .full_path(a.path)
                    .map(|(fp, p)| format!("[{fp}] m/{p}"))
                    .unwrap_or_else(|| "imported key".into());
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
                address: a.address.to_string().into(),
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

    fn recv_new(&mut self) {
        let g = self.ui.global::<WalletUi>();
        let comp = self.comp_at(g.get_recv_comp());
        let Some(s) = self.sessions.get_mut(self.active) else {
            return;
        };
        let Some(&kc) = s.recv_kcs.get(g.get_recv_type().max(0) as usize) else {
            return;
        };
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
        let parse_addr = |s: &str| -> Result<Address, String> {
            let s = s.trim();
            let s = s.strip_prefix("bitcoin:").unwrap_or(s);
            let s = s.split('?').next().unwrap_or(s);
            Address::from_str(s)
                .map_err(|e| format!("{s}: {e}"))?
                .require_network(w.network())
                .map_err(|_| format!("{s}: address is for another network"))
        };
        match lines.as_slice() {
            [] => Err(String::new()),
            [one] if !one.contains(',') => {
                let address = parse_addr(one)?;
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
                Ok(vec![Recipient { address, amount }])
            }
            many => many
                .iter()
                .enumerate()
                .map(|(i, l)| {
                    let (a, v) = l
                        .split_once(',')
                        .ok_or(format!("line {}: expected \"address, amount\"", i + 1))?;
                    let address = parse_addr(a).map_err(|e| format!("line {}: {e}", i + 1))?;
                    let v = v.trim();
                    let amount = if v == "!" {
                        None
                    } else {
                        Some(Amount::from_sat(
                            fmt::parse_amount(v, unit)
                                .ok_or(format!("line {}: invalid amount \"{v}\"", i + 1))?,
                        ))
                    };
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
        let b = w.balance(comp);
        let mut spendable = format!("spendable {}", fmt::amount(b.spendable(), unit));
        if b.frozen > 0 {
            spendable += &format!(" (+{} frozen)", fmt::amount(b.frozen, unit));
        }
        g.set_send_spendable(spendable.into());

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
        if !illidium_core::uri::is_uri(line) || line.contains('\n') {
            return;
        }
        match illidium_core::uri::parse(line) {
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
                    policy: self.policy(),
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
        if let Some(r) = self.review.take() {
            let _ = r.dialog.hide();
        }
        let Some(s) = self.session() else { return };
        let unit = self.unit.get();
        let d = ReviewDialog::new().expect("dialog");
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
            if let Some((vout, _)) = draft.change {
                let v = draft.psbt.unsigned_tx.output[vout].value.to_sat();
                fields.push(field(
                    "Change back to",
                    format!("{comp}  ·  {}", fmt::amount(v, unit)),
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
                "this computer (keys from the wallet's vault)",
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
            if let Some(r) = a.review.take() {
                let _ = r.dialog.hide();
            }
        }));
        d.on_copy_psbt(with_app!(self.me, |a| {
            if let Some(text) = a.review.as_ref().map(|r| r.draft.psbt.to_string()) {
                a.copy(&text);
            }
        }));
        d.on_sign(with_app!(self.me, |a| a.review_sign()));
        let _ = d.show();
        self.review = Some(Review {
            dialog: d,
            draft,
            session: self.active,
        });
    }

    fn review_sign(&mut self) {
        if let Some(idx) = self.review.as_ref().map(|r| r.session) {
            self.with_secrets(idx, Op::SignReview);
        }
    }

    fn do_review_sign(&mut self, secrets: &Secrets) {
        let Some(r) = &self.review else { return };
        let Some(s) = self.sessions.get_mut(r.session) else {
            return;
        };
        let signed = s
            .wallet
            .borrow_mut()
            .sign_draft(&r.draft, &SoftwareSigner { secrets });
        match signed {
            Ok(tx) => match s.client.broadcast(&tx) {
                Ok(server_txid) => {
                    // Keep our own copy: nothing the server says later can
                    // make the wallet forget or swap this transaction.
                    let txid = tx.compute_txid();
                    if server_txid != txid {
                        r.dialog.set_error(
                            format!("The server answered with a different transaction ID ({server_txid}). Not trusting it.").into(),
                        );
                    }
                    s.wallet.borrow_mut().record_own(
                        &tx,
                        &r.draft.prevouts,
                        illidium_chain::demo::now(),
                    );
                    let label = r.dialog.get_label();
                    if !label.trim().is_empty() {
                        s.wallet.borrow_mut().set_tx_label(txid, label.trim());
                    }
                    let _ = r.dialog.hide();
                    self.review = None;
                    self.send_clear();
                    self.ui.global::<WalletUi>().set_tab(TAB_HISTORY);
                }
                Err(e) => r.dialog.set_error(format!("Broadcast failed: {e}").into()),
            },
            Err(e) => r.dialog.set_error(format!("Signing failed: {e}").into()),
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
            "sign" => self.open_message(Some(address)),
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
        d.window().set_size(slint::LogicalSize::new(980.0, 660.0));
        let conf = w.confirmations(sum.height);
        let comps: Vec<_> = sum
            .compartments
            .iter()
            .filter_map(|c| w.compartment(*c).map(|c| c.name.clone()))
            .collect();
        d.set_txid(txid.to_string().into());
        d.set_fields(vm(vec![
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
        let (ins, outs) = flow_cards(&w, &flow, unit);
        d.set_inputs(vm(ins));
        d.set_outputs(vm(outs));
        d.on_copy(with_app!(self.me, |a, text: SharedString| a.copy(text.as_str())));
        let session = self.active;
        let weak_d = d.as_weak();
        d.on_save_label(with_app!(self.me, |a| {
            if let (Some(s), Some(d)) = (a.sessions.get(session), weak_d.upgrade()) {
                s.wallet
                    .borrow_mut()
                    .set_tx_label(txid, d.get_label().trim());
            }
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
            let weak = d.as_weak();
            d.on_dismiss(move || {
                if let Some(d) = weak.upgrade() {
                    let _ = d.hide();
                }
            });
            self.message = Some(d);
        }
        let d = self.message.as_ref().expect("just created");
        if let Some(a) = address {
            d.set_address(a.into());
            d.set_signature("".into());
            d.set_result("".into());
        }
        let _ = d.show();
    }

    fn message_sign(&mut self) {
        self.with_secrets(self.active, Op::SignMessage);
    }

    fn do_message_sign(&mut self, secrets: &Secrets) {
        let (Some(d), Some(s)) = (&self.message, self.sessions.get(self.active)) else {
            return;
        };
        let w = s.wallet.borrow();
        let res = Address::from_str(d.get_address().trim())
            .map_err(|e| e.to_string())
            .and_then(|a| a.require_network(w.network()).map_err(|e| e.to_string()))
            .and_then(|a| {
                w.addr_by_spk(&a.script_pubkey())
                    .map(|i| i.id)
                    .ok_or_else(|| "not an address of this wallet".to_string())
            })
            .and_then(|id| {
                w.sign_message(id, d.get_message().as_str(), secrets)
                    .map_err(|e| e.to_string())
            });
        match res {
            Ok(sig) => {
                d.set_signature(sig.into());
                d.set_result("Signed.".into());
                d.set_ok(true);
            }
            Err(e) => {
                d.set_result(e.into());
                d.set_ok(false);
            }
        }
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
                "✔ Valid: signed by the key of this address.".to_string(),
                true,
            ),
            Ok(false) => (
                "✘ Not valid for this address and message.".to_string(),
                false,
            ),
            Err(e) => (format!("✘ {e}"), false),
        };
        d.set_result(text.into());
        d.set_ok(ok);
    }

    fn open_info(&mut self) {
        if self.session().is_none() {
            return;
        }
        let d = WalletInfoDialog::new().expect("dialog");
        d.set_types(vm(ScriptType::ALL
            .iter()
            .map(|t| SharedString::from(t.label()))
            .collect()));
        d.on_show_seed(with_app!(self.me, |a, show: bool| {
            if show {
                a.with_secrets(a.active, Op::ShowSeed);
            } else if let Some(d) = &a.info {
                d.set_seed_words(vm(Vec::new()));
                d.set_seed_shown(false);
            }
        }));
        d.on_add_standard(with_app!(self.me, |a| a.info_add(false)));
        d.on_add_custom(with_app!(self.me, |a| a.info_add(true)));
        let _ = d.show();
        self.info = Some(d);
        self.refresh_info();
    }

    fn refresh_info(&self) {
        let (Some(d), Some(s)) = (&self.info, self.session()) else {
            return;
        };
        let w = s.wallet.borrow();
        d.set_window_title(format!("Wallet information — {}", w.name).into());
        d.set_fields(vm(vec![
            field("Name", w.name.clone()),
            field("Network", w.chain.name()),
            field(
                "Kind",
                if w.demo {
                    "demo · BIP39 seed + imported keys"
                } else {
                    "BIP39 seed"
                },
            ),
            field("File", s.path.display().to_string()),
            field(
                "Encryption",
                if s.key.is_some() {
                    "Argon2id (256 MiB, 3 passes) + XChaCha20-Poly1305"
                } else {
                    "none: anyone with the file can spend (Wallet → Password…)"
                },
            ),
            field(
                "Keys",
                if s.vault.locked() {
                    "sealed: the password is asked for each use"
                } else if s.vault.encrypted() {
                    "unlocked for this session (kept encrypted in memory); Wallet → Lock keys now"
                } else {
                    "kept encrypted in memory; stored unencrypted on disk"
                },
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
                        " · {} receive / {} change derived",
                        k.derived[0], k.derived[1]
                    )
                } else {
                    String::new()
                };
                field(&k.name, format!("{}{derived}", k.origin()))
            })
            .collect()));
        d.set_has_seed(w.has_seed());
    }

    fn info_add(&mut self, custom: bool) {
        self.with_secrets(self.active, Op::AddAccount { custom });
    }

    fn do_info_add(&mut self, custom: bool, secrets: &Secrets) {
        let (Some(d), Some(s)) = (&self.info, self.sessions.get_mut(self.active)) else {
            return;
        };
        let t = ScriptType::ALL[d.get_acct_type().clamp(0, 3) as usize];
        let res = if custom {
            let p = d.get_custom_path();
            let p = p.trim().trim_start_matches("m/");
            DerivationPath::from_str(&format!("m/{p}"))
                .map_err(|e| format!("invalid path: {e}"))
                .and_then(|path| {
                    let name = format!("{} m/{p}", t.short());
                    s.wallet
                        .borrow_mut()
                        .add_account_path(&name, path, t, secrets)
                        .map_err(|e| e.to_string())
                })
        } else {
            s.wallet
                .borrow_mut()
                .add_account(t, d.get_acct_number().max(0) as u32, secrets)
                .map_err(|e| e.to_string())
        };
        match res {
            Ok(kc) => {
                s.wallet.borrow_mut().recompute();
                s.recv_kcs.push(kc);
                d.set_message("Account added.".into());
                d.set_ok(true);
            }
            Err(e) => {
                d.set_message(e.into());
                d.set_ok(false);
            }
        }
        self.refresh_info();
        self.refresh_receive();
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

    fn import_keys(&mut self) {
        self.with_secrets(self.active, Op::ImportKeys);
    }

    /// Imports the keys from the dialog into the wallet and `secrets`.
    /// Returns whether any key was added.
    fn do_import_keys(&mut self, secrets: &mut Secrets) -> bool {
        let Some(d) = &self.import else { return false };
        let comp = self.comp_at(d.get_compartment());
        let Some(s) = self.session() else {
            return false;
        };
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
        let text = d.get_keys();
        let mut ok = 0;
        let mut errors = Vec::new();
        for (i, line) in text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .enumerate()
        {
            match s
                .wallet
                .borrow_mut()
                .import_wif(line, &types, comp, secrets)
            {
                Ok(_) => ok += 1,
                Err(e) => errors.push(format!("key {}: {e}", i + 1)),
            }
        }
        if errors.is_empty() {
            d.set_keys("".into());
        }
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
        ok > 0
    }

    // ------------------------------------------------------------ settings

    fn open_settings(&mut self) {
        let d = SettingsDialog::new().expect("dialog");
        let st = &self.settings;
        d.set_unit(st.unit_sat as i32);
        d.set_rbf(st.rbf);
        d.set_fee_preset(st.fee_preset as i32);
        d.set_spend_unconfirmed(st.spend_unconfirmed);
        d.set_warn_fee_rate(st.warn_fee_rate as i32);
        d.set_warn_fee_percent(st.warn_fee_percent as i32);
        d.set_dust(st.dust_threshold.min(i32::MAX as u64) as i32);
        d.set_tor_proxy(st.tor_proxy.as_str().into());
        d.set_min_servers(st.min_servers as i32);
        d.set_unlock_mode(st.unlock_mode as i32);
        let servers = Rc::new(VecModel::from(
            st.servers
                .iter()
                .map(|s| ServerRow {
                    host: s.host.as_str().into(),
                    port: s.port as i32,
                    tls: s.tls,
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
                    });
                    d.set_new_host("".into());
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
        d.on_remove_server(move |i| {
            if (i as usize) < slint::Model::row_count(&*list) {
                list.remove(i as usize);
            }
        });
        let weak = d.as_weak();
        d.on_cancel(move || {
            if let Some(d) = weak.upgrade() {
                let _ = d.hide();
            }
        });
        d.on_save(with_app!(self.me, |a| a.save_settings()));
        let _ = d.show();
        self.settings_dialog = Some(d);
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
            })
            .collect();
        let st = Settings {
            unit_sat: d.get_unit() == 1,
            rbf: d.get_rbf(),
            fee_preset: d.get_fee_preset().clamp(0, 2) as u8,
            spend_unconfirmed: d.get_spend_unconfirmed(),
            warn_fee_rate: d.get_warn_fee_rate().max(1) as f64,
            warn_fee_percent: d.get_warn_fee_percent().max(1) as f64,
            dust_threshold: d.get_dust().max(0) as u64,
            servers,
            tor_proxy: d.get_tor_proxy().trim().to_string(),
            min_servers: d.get_min_servers().max(1) as u32,
            open_wallets: self.settings.open_wallets.clone(),
            unlock_mode: d.get_unlock_mode().clamp(0, 1) as u8,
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
        if st.unlock_mode == 0 {
            for s in &mut self.sessions {
                s.vault.lock();
            }
        }
        self.unit
            .set(if st.unit_sat { Unit::Sat } else { Unit::Btc });
        for s in &self.sessions {
            let mut w = s.wallet.borrow_mut();
            w.dust_threshold = Amount::from_sat(st.dust_threshold);
        }
        self.settings = st;
        self.refresh();
    }

    fn open_alerts(&mut self) {
        if self.alerts_dialog.is_none() {
            self.alerts_dialog = Some(AlertsDialog::new().expect("dialog"));
        }
        let (Some(s), Some(d)) = (self.sessions.get(self.active), &self.alerts_dialog) else {
            return;
        };
        let w = s.wallet.borrow();
        let rows: Vec<Field> = w
            .alerts()
            .iter()
            .rev()
            .map(|a| {
                field(
                    &format!("{} · {}", w.name, fmt::date(a.time)),
                    a.text.clone(),
                )
            })
            .collect();
        d.set_alerts(vm(if rows.is_empty() {
            vec![field("", "No alerts for this wallet.")]
        } else {
            rows
        }));
        let _ = d.show();
    }

    // ------------------------------------------------------------ demo

    fn open_demo(&mut self) {
        if self.demo.is_none() {
            let d = DemoWindow::new().expect("window");
            d.on_wallet_changed(with_app!(self.me, |a| a.refresh_demo_wallets()));
            d.on_receive(with_app!(self.me, |a, confirm: bool| a.demo_receive(confirm)));
            d.on_mine(with_app!(self.me, |a, n: i32| a
                .chain
                .borrow_mut()
                .mine(n.max(1) as u32)));
            d.on_network_changed(with_app!(self.me, |a| {
                if let Some(d) = &a.demo {
                    let mut c = a.chain.borrow_mut();
                    c.fee_spike = d.get_fee_spike();
                    c.offline = d.get_offline();
                }
                a.refresh_send();
            }));
            d.on_dust(with_app!(self.me, |a| a.demo_dust()));
            d.on_generate(with_app!(self.me, |a, n: i32| a.demo_generate(n.max(1) as usize)));
            d.on_lie(with_app!(self.me, |a, what: SharedString| a.demo_lie(what.as_str())));
            self.demo = Some(d);
        }
        self.refresh_demo_wallets();
        self.refresh_demo_info();
        if let Some(d) = &self.demo {
            let _ = d.show();
        }
    }

    fn demo_session(&self) -> Option<usize> {
        let i = self.demo.as_ref()?.get_wallet().max(0) as usize;
        (i < self.sessions.len()).then_some(i)
    }

    fn refresh_demo_wallets(&self) {
        let Some(d) = &self.demo else { return };
        d.set_wallets(vm(self
            .sessions
            .iter()
            .map(|s| SharedString::from(s.wallet.borrow().name.as_str()))
            .collect()));
        if d.get_wallet() as usize >= self.sessions.len() {
            d.set_wallet(0);
        }
        let comps = self
            .demo_session()
            .map(|i| {
                self.sessions[i]
                    .wallet
                    .borrow()
                    .compartments()
                    .iter()
                    .map(|c| SharedString::from(c.name.as_str()))
                    .collect()
            })
            .unwrap_or_default();
        d.set_compartments(vm(comps));
    }

    fn refresh_demo_info(&self) {
        let Some(d) = &self.demo else { return };
        let c = self.chain.borrow();
        let f = c.fee_estimates();
        d.set_chain_info(
            format!(
                "block {}  ·  mempool {} tx\nfees {:.0} / {:.0} / {:.0} sat/vB",
                c.height(),
                c.mempool_len(),
                f.slow,
                f.normal,
                f.fast
            )
            .into(),
        );
    }

    fn demo_receive(&mut self, confirm: bool) {
        let (Some(d), Some(i)) = (&self.demo, self.demo_session()) else {
            return;
        };
        let Ok(sats) = d.get_amount().trim().replace([' ', '_'], "").parse::<u64>() else {
            d.set_message("Amount must be a number of satoshis.".into());
            return;
        };
        let from = TYPES[d.get_from_type().clamp(0, 3) as usize];
        let s = &self.sessions[i];
        let spk = if d.get_to_address().trim().is_empty() {
            let mut w = s.wallet.borrow_mut();
            let to = TYPES[d.get_to_type().clamp(0, 3) as usize];
            let comp = w
                .compartments()
                .get(d.get_compartment().max(0) as usize)
                .map(|c| c.id)
                .unwrap_or(0);
            let kc = w
                .keychains()
                .iter()
                .find(|k| k.script_type() == Some(to))
                .map(|k| k.id);
            match kc.and_then(|kc| w.reveal(kc, false, comp)) {
                Some(id) => w.addr(id).spk.clone(),
                None => {
                    d.set_message("This wallet has no account of that type.".into());
                    return;
                }
            }
        } else {
            let network = s.wallet.borrow().network();
            match Address::from_str(d.get_to_address().trim())
                .map_err(|e| e.to_string())
                .and_then(|a| a.require_network(network).map_err(|e| e.to_string()))
            {
                Ok(a) => a.script_pubkey(),
                Err(e) => {
                    d.set_message(format!("Bad address: {e}").into());
                    return;
                }
            }
        };
        let mut c = self.chain.borrow_mut();
        c.incoming(&spk, Amount::from_sat(sats), from);
        if confirm {
            c.mine(1);
        }
        d.set_message(format!("Sent {} to the wallet.", fmt::sats(sats)).into());
    }

    fn demo_dust(&mut self) {
        let (Some(d), Some(i)) = (&self.demo, self.demo_session()) else {
            return;
        };
        let targets: Vec<_> = self.sessions[i]
            .wallet
            .borrow()
            .addresses()
            .iter()
            .filter(|a| a.tx_count > 0)
            .take(5)
            .map(|a| (a.spk.clone(), Amount::from_sat(546)))
            .collect();
        if targets.is_empty() {
            d.set_message("Receive something first: dust goes to used addresses.".into());
            return;
        }
        self.chain
            .borrow_mut()
            .incoming_many(&targets, ScriptType::P2wpkh);
        d.set_message(format!("Dust sent to {} addresses.", targets.len()).into());
    }

    fn demo_lie(&mut self, what: &str) {
        let (Some(d), Some(i)) = (&self.demo, self.demo_session()) else {
            return;
        };
        let w = self.sessions[i].wallet.borrow();
        let mut chain = self.chain.borrow_mut();
        let msg = match what {
            "parent" => {
                let spk = w
                    .addresses()
                    .iter()
                    .find(|a| a.revealed)
                    .map(|a| a.spk.clone());
                match spk {
                    Some(spk) => {
                        chain.lie_tampered_parent(&spk, Amount::from_sat(120_000));
                        "Sent a real payment, with a tampered parent transaction."
                    }
                    None => "Receive something first.",
                }
            }
            "forge" => match w.utxos().next().map(|u| u.outpoint) {
                Some(op) => {
                    chain.lie_forged_spend(op);
                    "The server claims one of your coins was spent (unsigned)."
                }
                None => "The wallet has no coins to attack.",
            },
            "drop" => {
                let last = w
                    .history()
                    .iter()
                    .rev()
                    .find(|s| s.ours && s.height.is_none())
                    .map(|s| s.txid);
                match last {
                    Some(t) => {
                        chain.lie_dropped(t);
                        "The server claims your last unconfirmed transaction is gone."
                    }
                    None => "Send something first (and do not mine it).",
                }
            }
            _ => "",
        };
        d.set_message(msg.into());
    }

    fn demo_generate(&mut self, n: usize) {
        if self.generation.is_some() {
            return;
        }
        let Some(i) = self.demo_session() else { return };
        let ours = self.sessions[i]
            .wallet
            .borrow_mut()
            .demo_addresses((n / 400).clamp(5, 150));
        let (tip, time) = {
            let c = self.chain.borrow();
            (c.height(), c.tip_time())
        };
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let _ = tx.send(generate_history(&ours, n, tip, time));
        });
        self.generation = Some(Generation {
            rx,
            count: n,
            started: Instant::now(),
        });
        if let Some(d) = &self.demo {
            d.set_generating(true);
        }
    }

    // ------------------------------------------------------------ status

    fn refresh_status(&self) {
        let unit = self.unit.get();
        let c = self.chain.borrow();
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
                self.ui.set_balance_extra(extra.join("  ·  ").into());
                self.ui.set_demo(w.demo);
                self.ui
                    .set_connection(format!("{}  ·  block {}", c.description(), w.tip()).into());
            }
            None => {
                self.ui.set_balance("".into());
                self.ui.set_balance_extra("".into());
                self.ui.set_demo(false);
                self.ui.set_connection(c.description().into());
            }
        }
        self.ui.set_connected(!c.offline);
        let alerts = self
            .session()
            .map(|s| s.wallet.borrow().alerts().len())
            .unwrap_or(0);
        self.ui.set_alerts(alerts as i32);
    }
}

/// Flow cards for the flow view: inputs, then outputs with the fee last.
fn flow_cards(w: &Wallet, f: &Flow, unit: Unit) -> (Vec<FlowCard>, Vec<FlowCard>) {
    let grey = slint::Color::from_rgb_u8(0x9a, 0xa0, 0xa8);
    let fee_color = slint::Color::from_rgb_u8(0xe0, 0x7a, 0x3e);
    let max = f
        .inputs
        .iter()
        .chain(&f.outputs)
        .filter_map(|i| i.amount)
        .max()
        .unwrap_or(1)
        .max(1) as f32;
    let weight = |a: Option<u64>| (a.unwrap_or(0) as f32 / max).sqrt();
    let card = |it: &illidium_core::wallet::FlowItem, input: bool| {
        let (tag, color) = match it.owner {
            Owner::Mine {
                compartment,
                change,
                ..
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
                (tag, color)
            }
            Owner::External => (
                (if input { "EXTERNAL" } else { "SENT TO" }).to_string(),
                grey,
            ),
        };
        let mut address = it.address.clone().unwrap_or_default();
        if !it.label.is_empty() {
            address = format!("{address}  ({})", it.label);
        }
        FlowCard {
            tag: tag.into(),
            address: address.into(),
            amount: it
                .amount
                .map(|a| fmt::amount(a, unit))
                .unwrap_or_else(|| "?".into())
                .into(),
            color,
            weight: weight(it.amount),
        }
    };
    let ins = f.inputs.iter().map(|i| card(i, true)).collect();
    let mut outs: Vec<FlowCard> = f.outputs.iter().map(|o| card(o, false)).collect();
    outs.push(FlowCard {
        tag: "FEE".into(),
        address: match f.fee {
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
        weight: weight(f.fee),
    });
    (ins, outs)
}

#[cfg(feature = "screenshot")]
trait CloneOpt {
    fn clone_strong_opt(&self) -> Option<DemoWindow>;
}

#[cfg(feature = "screenshot")]
impl CloneOpt for Option<DemoWindow> {
    fn clone_strong_opt(&self) -> Option<DemoWindow> {
        self.as_ref().map(|d| d.clone_strong())
    }
}

/// Scripted steps for `--screenshot` (headless rendering of every window).
#[cfg(feature = "screenshot")]
impl App {
    pub fn shot_scenario(&mut self) {
        // Some payments to different compartments and types, some confirmed.
        if let Some(d) = self.demo.clone_strong_opt() {
            for (comp, ty, amount, confirm) in [
                (0, 0, "1250000", true),
                (1, 1, "48000000", true),
                (2, 2, "3300000", true),
                (3, 3, "760000", false),
                (1, 0, "15000000", true),
            ] {
                d.set_compartment(comp);
                d.set_to_type(ty);
                d.set_amount(amount.into());
                self.demo_receive(confirm);
            }
        }
        // Bulk history, synchronously.
        let ours = self.sessions[0].wallet.borrow_mut().demo_addresses(10);
        let (tip, time) = {
            let c = self.chain.borrow();
            (c.height(), c.tip_time())
        };
        self.chain
            .borrow_mut()
            .inject_history(generate_history(&ours, 3000, tip, time));
        self.chain.borrow_mut().mine(2);
        self.tick();
        self.demo_dust();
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
        self.recv_new();
        self.recv_new();
    }

    pub fn shot_send(&mut self) {
        let addr = {
            let w = self.sessions[0].wallet.borrow();
            let a = Address::from_script(
                &illidium_chain::demo::random_external_spk(ScriptType::P2tr),
                w.network(),
            )
            .expect("valid script");
            a.to_string()
        };
        let g = self.ui.global::<WalletUi>();
        g.set_send_to(format!("bitcoin:{addr}?amount=0.12&label=Rent%20December").into());
        g.set_send_comp(1);
        self.refresh_send();
    }

    pub fn shot_lies(&mut self) {
        if let Some(d) = &self.demo {
            d.set_wallet(0);
        }
        self.demo_lie("forge");
        self.demo_lie("parent");
        self.tick();
        self.tick();
    }

    pub fn shot_settings(&mut self) {
        self.settings.servers = vec![
            Server {
                host: "electrum.example.org".into(),
                port: 50002,
                tls: true,
            },
            Server {
                host: "10.0.0.5".into(),
                port: 50001,
                tls: false,
            },
            Server {
                host: "fulcrum.example.net".into(),
                port: 50002,
                tls: true,
            },
        ];
        self.open_settings();
    }

    pub fn shot_new_wallet(&mut self) {
        self.open_new_dialog();
        if let Some(d) = &self.new_dialog {
            d.set_password("correct horse".into());
            d.set_confirm("correct horse".into());
        }
    }

    pub fn shot_open_wallet(&mut self) {
        self.open_open_dialog(None, "");
    }

    pub fn shot_unlock(&mut self) {
        self.open_unlock_dialog(0, Op::SignReview);
    }

    pub fn shot_password(&mut self) {
        self.open_password_dialog();
    }

    pub fn shot_alerts(&mut self) {
        self.open_alerts();
    }

    pub fn shot_review(&mut self) {
        self.send_pay();
    }

    pub fn shot_tx(&mut self) {
        let txid = self.sessions[0]
            .wallet
            .borrow()
            .history()
            .iter()
            .rev()
            .find(|s| s.kind == illidium_core::wallet::TxKind::Outgoing)
            .map(|s| s.txid.to_string());
        if let Some(t) = txid {
            self.open_tx(&t);
        }
    }

    pub fn shot_many_wallets(&mut self) {
        for _ in 0..7 {
            self.menu("new-demo");
        }
        self.switch_to(0);
        self.ui.global::<WalletUi>().set_tab(2);
    }

    pub fn shot_dialogs(&mut self) {
        self.open_info();
        self.open_message(None);
    }
}

/// A new file name in the wallets folder: `<name>-<random>.illidium`.
fn new_wallet_path(name: &str) -> PathBuf {
    use bitcoin::secp256k1::rand::RngCore;
    let slug = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .split('-')
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    let mut r = [0u8; 3];
    bitcoin::secp256k1::rand::thread_rng().fill_bytes(&mut r);
    let tag: String = r.iter().map(|b| format!("{b:02x}")).collect();
    crate::settings::wallets_dir().join(format!(
        "{}-{tag}.{}",
        if slug.is_empty() {
            "wallet"
        } else {
            slug.as_str()
        },
        illidium_store::EXTENSION
    ))
}
