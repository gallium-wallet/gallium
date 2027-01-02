//! Whole journeys through the app: its own start, windows and buttons, with a
//! stand-in for the signer on the other end of real pipes. The stand-in
//! answers as the signer does and signs with the same code; nothing of the
//! signer's windows is here. Linux only, where the tests run.

use std::io;
use std::sync::mpsc::{Receiver, channel};

use crate::{AddrRow, CoinPickerDialog};
use bitcoin::psbt::Psbt;
use gallium_core::secrets::Secrets;
use gallium_harden::launch::Started;
use gallium_harden::spawn::Pipes;
use gallium_pipe::{Call, Incoming, Outbox, Reply, VERSION, WalletFile};
use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementRoot};

use super::explore::Found;
use super::*;

const FILE: &str = "journey";
const CHAIN: Chain = Chain::Testnet4;

struct StandIn {
    calls: Receiver<Call>,
    out: Outbox<Reply>,
    wallet: WalletData,
    secrets: Secrets,
    /// The wallets it was told to close.
    closed: Vec<WalletId>,
}

impl StandIn {
    /// Ready for the app to ask for a signer, holding one demo wallet.
    fn plug_in() -> StandIn {
        let (app_reads, signer_writes) = io::pipe().expect("a pipe");
        let (signer_reads, app_writes) = io::pipe().expect("a pipe");
        let (_, lifeline) = io::pipe().expect("a pipe");
        let (tx, calls) = channel();
        let out = gallium_pipe::serve(signer_reads, signer_writes, move |m| {
            if let Incoming::Msg(call) = m {
                let _ = tx.send(call);
            }
        });
        let pipes = Pipes {
            stdin: std::fs::File::from(std::os::fd::OwnedFd::from(app_writes)),
            stdout: std::fs::File::from(std::os::fd::OwnedFd::from(app_reads)),
        };
        crate::signer::stand_in::set(Started::stand_in(pipes, lifeline));
        let (w, secrets) = Wallet::demo(CHAIN);
        StandIn {
            calls,
            out,
            wallet: w.snapshot(backend_of(true)),
            secrets,
            closed: Vec::new(),
        }
    }

    fn answer(&mut self) {
        while let Ok(Call { id, req }) = self.calls.try_recv() {
            let res = match req {
                Request::Hello { .. } => Response::Hello {
                    version: VERSION,
                    signer: "stand-in".into(),
                },
                Request::ListWallets => Response::Wallets {
                    dir: "/stand-in".into(),
                    wallets: vec![WalletFile {
                        file: FILE.into(),
                        name: self.wallet.name.clone(),
                        network: self.wallet.chain.clone(),
                        demo: true,
                        encrypted: false,
                        modified: 0,
                    }],
                },
                Request::OpenWallet { file, .. } => Response::Opened {
                    wallet: 1,
                    file,
                    encrypted: false,
                    data: Box::new(self.wallet.clone()),
                },
                Request::SignPsbt { psbt, .. } => {
                    let mut psbt: Psbt = psbt.parse().expect("a PSBT");
                    gallium_core::device::sign(&mut psbt, &self.secrets, CHAIN.network())
                        .expect("signs");
                    Response::PsbtSigned {
                        psbt: psbt.to_string(),
                    }
                }
                Request::SaveWallet { .. } => Response::Saved,
                // As if its user said yes.
                Request::AddWatch { items, .. } => {
                    let mut w = Wallet::watch_only("", CHAIN);
                    for i in &items {
                        let item = gallium_core::watch::parse_item(i, CHAIN).expect("an item");
                        w.add_watch(&item, ScriptType::P2wpkh, 0).expect("new");
                    }
                    Response::Watched {
                        keychains: w.snapshot("").keychains,
                        errors: Vec::new(),
                    }
                }
                Request::RemoveWatch { .. } => Response::WatchRemoved,
                Request::CloseWallet { wallet } => {
                    self.closed.push(wallet);
                    Response::Closed
                }
                Request::Front { .. } | Request::Show => Response::Shown,
                Request::Switches => Response::Switches {
                    switches: Vec::new(),
                },
                other => panic!("the stand-in was not taught {other:?}"),
            };
            self.out.send(Reply::Response { id, res });
        }
    }
}

struct Journey {
    app: Rc<RefCell<App>>,
    ui: MainWindow,
    _timer: Timer,
    signer: StandIn,
}

impl Journey {
    /// The app started, and its wallet opened from the start screen.
    fn opened() -> Journey {
        i_slint_backend_testing::init_no_event_loop();
        let signer = StandIn::plug_in();
        let (app, ui, timer) = start(true, false).expect("the app");
        // Not this machine's.
        app.borrow_mut().settings = Settings::default();
        let mut j = Journey {
            app,
            ui,
            _timer: timer,
            signer,
        };
        j.until("the wallet listed", |j| {
            !j.app.borrow().start_files.is_empty()
        });
        j.ui.set_file_selected(0);
        j.ui.invoke_open_file();
        j.until("the wallet opened and paid", |j| {
            j.app
                .borrow()
                .sessions
                .first()
                .is_some_and(|s| s.wallet.borrow().total_balance().confirmed > 0)
        });
        j
    }

    /// What the app's timer does, and the signer's answers, until `done`.
    fn until(&mut self, what: &str, done: impl Fn(&Journey) -> bool) {
        let t = Instant::now();
        loop {
            self.signer.answer();
            self.app.borrow_mut().tick();
            if done(self) {
                return;
            }
            assert!(t.elapsed() < Duration::from_secs(30), "{what}: never");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A payment on review, with its file window open.
    fn reviewing(&mut self) -> (ReviewDialog, TxFileDialog) {
        let (other, _) = Wallet::from_mnemonic(
            "other",
            CHAIN,
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            "",
            &[ScriptType::P2wpkh],
        )
        .expect("a wallet");
        let to = other.addresses()[0].address.to_string();
        let g = self.ui.global::<WalletUi>();
        g.set_send_to(to.into());
        g.set_send_amount("0.001".into());
        g.invoke_send_pay();
        assert_eq!(g.get_send_error(), "");
        let review = self.review();
        press(&review, "PSBT & transaction tools, closed");
        press(&review, "Save / read file…");
        let files = self
            .app
            .borrow()
            .tx_file
            .as_ref()
            .expect("files")
            .clone_strong();
        assert!(review.window().is_visible() && files.window().is_visible());
        (review, files)
    }

    fn review(&self) -> ReviewDialog {
        let a = self.app.borrow();
        a.review.as_ref().expect("a review").dialog.clone_strong()
    }

    /// Signed, which closes the file window (it was about the unsigned
    /// one), and the window opened again for the signed one.
    fn signed(&mut self, review: &ReviewDialog, files: &TxFileDialog) -> TxFileDialog {
        press(review, "Continue to signer…");
        self.until("signed", |j| {
            let a = j.app.borrow();
            a.review.as_ref().is_some_and(|r| r.signed.is_some())
        });
        assert!(!files.window().is_visible());
        press(review, "Save to a drive…");
        let files = self
            .app
            .borrow()
            .tx_file
            .as_ref()
            .expect("files")
            .clone_strong();
        assert!(files.window().is_visible());
        files
    }

    fn history(&self) -> usize {
        let wallet = self.app.borrow().sessions[0].wallet.clone();
        wallet.borrow().history().len()
    }

    fn both_gone(&self, review: &ReviewDialog, files: &TxFileDialog) {
        let a = self.app.borrow();
        assert!(a.review.is_none() && a.tx_file.is_none());
        assert!(!review.window().is_visible(), "the review is gone");
        assert!(!files.window().is_visible(), "the file window is gone");
    }
}

/// Presses the button of that name, which must be usable.
fn press(w: &impl ElementRoot, name: &str) {
    let button = ElementHandle::find_by_accessible_label(w, name)
        .find(|e| e.accessible_role() == Some(AccessibleRole::Button))
        .unwrap_or_else(|| panic!("no button {name:?}"));
    assert_ne!(button.accessible_enabled(), Some(false), "{name} is off");
    button.invoke_accessible_default_action();
}

/// Cancelling a review takes its file window with it, signed or not.
#[test]
fn cancelled() {
    let mut j = Journey::opened();
    let before = j.history();
    let (review, files) = j.reviewing();
    press(&review, "Cancel");
    j.both_gone(&review, &files);

    let (review, files) = j.reviewing();
    let files = j.signed(&review, &files);
    press(&review, "Discard");
    j.both_gone(&review, &files);
    assert_eq!(j.history(), before, "nothing was sent");
}

/// Sent: both windows go, and the payment is in History.
#[test]
fn broadcast() {
    let mut j = Journey::opened();
    let before = j.history();
    let (review, files) = j.reviewing();
    let files = j.signed(&review, &files);
    press(&review, "Broadcast");
    j.both_gone(&review, &files);
    assert_eq!(j.history(), before + 1);
}

/// The pending payment leads to its row, whatever was searched; clearing
/// brings back the list and its balances.
#[test]
fn pending_leads_to_its_rows() {
    let mut j = Journey::opened();
    let (review, files) = j.reviewing();
    j.signed(&review, &files);
    press(&review, "Broadcast");
    let all = j.history();
    let a = j.app.borrow();
    a.refresh_history();
    let g = a.ui.global::<WalletUi>();
    let pending = {
        let w = a.sessions[0].wallet.borrow();
        w.history()
            .iter()
            .filter(|t| crate::models::pending(t))
            .count()
    };
    assert!(pending > 0 && g.get_dash_pending().starts_with(&pending.to_string()));
    assert!(!g.get_dash_pending_out().is_empty());
    assert!(!g.get_history_filtered());
    g.set_history_search("nothing like it".into());
    a.history_filtered();
    assert_eq!(g.get_history().row_count(), 0);
    a.history_show(HistoryKind::PENDING);
    assert_eq!(g.get_history().row_count(), pending);
    assert!(g.get_history_filtered());
    assert!(
        g.get_history_count()
            .starts_with(&format!("{pending} of {all} "))
    );
    assert_eq!(g.get_history().row_data(0).unwrap().balance, "");
    a.history_show(0);
    assert_eq!(g.get_history().row_count(), all);
}

/// Spending is offered only where there is a coin to spend: not from an
/// empty address, nor from one whose coins are frozen.
#[test]
fn spend_offered_only_with_coins() {
    let j = Journey::opened();
    let a = j.app.borrow();
    let g = a.ui.global::<WalletUi>();
    let s = &a.sessions[0];
    g.set_addr_show_unused(true);
    a.refresh_addresses();
    let rows = || -> Vec<AddrRow> { g.get_addresses().iter().collect() };
    assert!(rows().iter().any(|r| r.has_coins));
    assert!(rows().iter().any(|r| !r.has_coins && r.spendable));
    for r in rows() {
        assert_eq!(r.has_coins, !r.balance.is_empty(), "{}", r.address);
    }
    let pick = |ids: &[i32]| {
        *s.addrs.selected.borrow_mut() = ids.iter().map(|i| *i as usize).collect();
        g.set_addr_selected_id(ids[0]);
        a.refresh_addr_selection(false);
        g.get_addr_selected_spendable()
    };
    let paid = rows().iter().find(|r| r.has_coins).unwrap().id;
    let empty = rows().iter().find(|r| !r.has_coins).unwrap().id;
    assert!(pick(&[paid]));
    assert!(!pick(&[empty]));
    assert!(pick(&[empty, paid]));
    s.wallet
        .borrow_mut()
        .set_address_frozen(paid as usize, true);
    a.refresh_addresses();
    assert!(!rows().iter().find(|r| r.id == paid).unwrap().has_coins);
    assert!(!pick(&[paid]));
}

/// A label given from a row's menu is that row's title, and goes again.
#[test]
fn labelled_from_the_list() {
    let j = Journey::opened();
    let g = j.ui.global::<WalletUi>();
    let row = || g.get_history().row_data(0).unwrap();
    let txid = row().txid;
    let label = |text: &str| {
        g.invoke_label_tx(txid.clone());
        let d = {
            let a = j.app.borrow();
            a.label_dialog.as_ref().expect("asked").clone_strong()
        };
        let before = d.get_label();
        d.set_label(text.into());
        press(&d, "Save");
        assert!(!d.window().is_visible());
        before
    };
    assert_eq!(label(" Rent "), "");
    assert_eq!(row().description, "Rent");
    assert_eq!(label(""), "Rent");
    assert_eq!(row().description, "Received bitcoin");
}

/// Closing a wallet moves the tabs after it: the windows of another one
/// still mean their own wallet, and go with it.
#[test]
fn windows_keep_their_wallet() {
    let mut j = Journey::opened();
    // The same wallet three times: a label in the wrong one would show.
    let copy = j.app.borrow().sessions[0]
        .wallet
        .borrow()
        .snapshot(backend_of(true));
    for (id, name) in [(7, "second"), (8, "third")] {
        let mut a = j.app.borrow_mut();
        a.add_opened(id, name.into(), false, &copy).expect("opens");
    }
    let second = j.app.borrow().sessions[1].wallet.clone();
    let third = j.app.borrow().sessions[2].wallet.clone();
    j.app.borrow_mut().switch_to(1);
    let txid = second.borrow().history()[0].txid;
    j.app.borrow_mut().open_tx(&txid.to_string());
    let tx = j.app.borrow().tx_windows[0].dialog.clone_strong();
    let (review, files) = j.reviewing();
    j.app.borrow_mut().open_wizard(true);
    j.app.borrow_mut().close_session(0);

    let named = |w: &Shared<Wallet>| w.borrow().summary(&txid).unwrap().label.clone();
    let before = named(&third);
    tx.set_label("Of the second".into());
    tx.invoke_save_label();
    assert_eq!(named(&second), "Of the second");
    assert_eq!(named(&third), before);
    {
        let a = j.app.borrow();
        let r = a.review.as_ref().expect("still open");
        let of = wallet_of(&a.sessions, r.session).unwrap();
        assert!(Rc::ptr_eq(&of.wallet, &second));
        // Chosen when it was the second of three.
        let to = a.sweep_wallet(a.wizard.as_ref().unwrap()).unwrap();
        assert!(Rc::ptr_eq(&to.wallet, &second));
    }

    j.app.borrow_mut().close_session(0);
    assert!(!tx.window().is_visible());
    j.both_gone(&review, &files);
    let a = j.app.borrow();
    assert!(a.sweep_wallet(a.wizard.as_ref().unwrap()).is_none());
    assert!(Rc::ptr_eq(&a.sessions[0].wallet, &third));
}

fn spends(r: &Review) -> Vec<OutPoint> {
    let mut v: Vec<_> = r
        .psbt
        .unsigned_tx
        .input
        .iter()
        .map(|i| i.previous_output)
        .collect();
    v.sort();
    v
}

/// The coins changed from Review: cancelled, nothing is another; used, the
/// review is a new one with exactly those coins; signed, they are fixed.
#[test]
fn coins_changed_from_review() {
    let mut j = Journey::opened();
    let (review, _) = j.reviewing();
    let proposed = spends(j.app.borrow().review.as_ref().unwrap());
    let picker = |j: &Journey| {
        let a = j.app.borrow();
        a.picker.as_ref().map(|p| p.dialog.clone_strong())
    };
    let ticked = |d: &CoinPickerDialog| -> Vec<usize> {
        let rows = d.get_rows();
        (0..rows.row_count())
            .filter(|i| rows.row_data(*i).unwrap().state == 2)
            .collect()
    };
    press(&review, "Edit selection…");
    let d = picker(&j).expect("the picker");
    assert_eq!(d.get_count() as usize, proposed.len());
    assert_eq!(ticked(&d).len(), proposed.len(), "the proposed are ticked");
    press(&d, "Clear selection");
    assert_eq!(d.get_count(), 0);
    assert!(!d.get_can_use(), "an empty selection is not automatic");
    press(&d, "Cancel");
    assert!(picker(&j).is_none() && !d.window().is_visible());
    let a = j.app.borrow();
    assert_eq!(spends(a.review.as_ref().unwrap()), proposed);
    assert!(a.sessions[0].send_coins.is_empty(), "still automatic");
    drop(a);

    // One more coin than proposed.
    press(&review, "Edit selection…");
    let d = picker(&j).expect("the picker");
    let rows = d.get_rows();
    let more = (0..rows.row_count())
        .find(|i| {
            let r = rows.row_data(*i).unwrap();
            r.state == 0 && r.enabled
        })
        .expect("another coin");
    d.invoke_toggle(more as i32);
    let n = proposed.len() + 1;
    assert_eq!((d.get_count() as usize, d.get_can_use()), (n, true));
    press(&d, &format!("Use {n} coins"));
    assert!(!review.window().is_visible(), "the old review is gone");
    let new = j.review();
    let now = {
        let a = j.app.borrow();
        let r = a.review.as_ref().unwrap();
        assert!(proposed.iter().all(|op| spends(r).contains(op)));
        assert!(r.signed.is_none());
        let mut chosen = a.sessions[0].send_coins.clone();
        chosen.sort();
        assert_eq!(chosen, spends(r), "the form has them too");
        chosen
    };
    assert_eq!(now.len(), n);

    // Signed meanwhile: the picker cannot change it any more.
    press(&new, "Edit selection…");
    let d = picker(&j).expect("the picker");
    press(&new, "Continue to signer…");
    j.until("signed", |j| {
        let a = j.app.borrow();
        a.review.as_ref().is_some_and(|r| r.signed.is_some())
    });
    d.invoke_use();
    assert!(d.get_problem().contains("cannot change"));
    d.invoke_use_automatic();
    let a = j.app.borrow();
    assert_eq!(spends(a.review.as_ref().unwrap()), now);
    drop(a);
    assert_eq!(
        ElementHandle::find_by_accessible_label(&new, "Edit selection…").count(),
        0
    );
}

/// The Send page: its preview is what Review has; chosen coins are given up
/// for another compartment only when asked; mixing is asked for again when
/// the coins change; a list of payments outlives paying one.
/// A label stays with its address: a new one gets only what was typed for
/// it, whatever row, compartment or account came before.
#[test]
fn a_label_is_of_one_address() {
    let mut j = Journey::opened();
    let (review, files) = j.reviewing();
    press(&review, "Cancel");
    j.both_gone(&review, &files);
    let ui = j.ui.clone_strong();
    let g = ui.global::<WalletUi>();
    let label = |j: &Journey| {
        let a = j.app.borrow();
        let s = &a.sessions[0];
        let id = s.recv_current.expect("an address");
        (id as i32, s.wallet.borrow().addr(id).label.clone())
    };
    let new = |g: &WalletUi| g.invoke_recv_new_anyway();
    g.set_recv_label("Invoice 1".into());
    new(&g);
    let (first, said) = label(&j);
    assert_eq!(said, "Invoice 1");
    assert_eq!(g.get_recv_activity(), "Unused");
    // The next one does not take it over, in the field neither.
    new(&g);
    let (second, said) = label(&j);
    assert!(second != first && said.is_empty() && g.get_recv_label().is_empty());
    // Picked: its label; then a new one again.
    g.invoke_recv_pick(first);
    assert_eq!(g.get_recv_label(), "Invoice 1");
    new(&g);
    assert_eq!(label(&j).1, "");
    // Another compartment: the label is not left in the field.
    g.invoke_recv_pick(first);
    g.invoke_recv_changed();
    assert!(!g.get_recv_has_address() && g.get_recv_label().is_empty());
    // Typed on purpose: it stays over that, and is the new one's.
    g.set_recv_label("Invoice 2".into());
    g.invoke_recv_changed();
    new(&g);
    assert_eq!(label(&j).1, "Invoice 2");
    // Changed, and cleared.
    g.invoke_recv_pick(first);
    g.set_recv_label(" Paid ".into());
    g.invoke_recv_save_label();
    assert_eq!(
        (label(&j).1.as_str(), g.get_recv_label().as_str()),
        ("Paid", "Paid")
    );
    g.set_recv_label("".into());
    g.invoke_recv_save_label();
    assert_eq!(label(&j).1, "");
}

#[test]
fn the_send_page() {
    let mut j = Journey::opened();
    let (review, files) = j.reviewing();
    press(&review, "Cancel");
    j.both_gone(&review, &files);
    let ui = j.ui.clone_strong();
    let g = ui.global::<WalletUi>();
    let shown = |g: &WalletUi| (g.get_send_decrease(), g.get_send_inputs_count());
    g.invoke_send_changed();
    assert!(g.get_send_ready(), "{}", g.get_send_preview_note());
    let before = shown(&g);
    g.invoke_send_pay();
    {
        let a = j.app.borrow();
        let d = &a.review.as_ref().unwrap().draft;
        let less = d.external_amount + d.fee;
        assert_eq!(before.0, fmt::amount(less, a.unit.get()).as_str());
        assert_eq!(before.1 as usize, d.prevouts.len());
    }
    press(&j.review(), "Cancel");

    // A second compartment, with chosen coins.
    let coin = {
        let a = j.app.borrow();
        let mut w = a.sessions[0].wallet.borrow_mut();
        w.add_compartment("Other");
        w.utxos().next().unwrap().outpoint
    };
    j.app.borrow_mut().refresh();
    let chosen = |j: &Journey| j.app.borrow().sessions[0].send_coins.clone();
    let here = g.get_send_comp();
    j.app.borrow_mut().set_send_coins(vec![coin]);
    let other = g.get_compartment_names().row_count() as i32 - 1;
    g.set_send_comp_shown(other);
    g.invoke_send_comp_picked();
    assert_eq!(g.get_send_switch_to(), "Other");
    assert_eq!((g.get_send_comp(), chosen(&j)), (here, vec![coin]));
    g.invoke_send_switch(false);
    assert_eq!((g.get_send_comp_shown(), chosen(&j)), (here, vec![coin]));
    // The coin belongs elsewhere now: mixing, to be confirmed.
    {
        let a = j.app.borrow();
        let w = &a.sessions[0].wallet;
        let to = w.borrow().compartments().last().unwrap().id;
        w.borrow_mut().set_utxos_compartment(&[coin], to);
    }
    j.app.borrow_mut().refresh();
    assert!(g.get_send_mixing_open());
    g.invoke_send_pay();
    assert!(g.get_send_error().contains("MIX"), "{}", g.get_send_error());
    g.set_send_allow_mixing(true);
    g.set_send_mix_confirm("MIX".into());
    g.invoke_send_changed();
    assert!(g.get_send_mixing_needed() && !g.get_send_mixing_open());
    j.app.borrow_mut().set_send_coins(Vec::new());
    assert!(!g.get_send_allow_mixing(), "not for other coins");
    j.app.borrow_mut().set_send_coins(vec![coin]);
    g.invoke_send_changed();
    assert!(g.get_send_mixing_open());
    g.set_send_comp_shown(other);
    g.invoke_send_comp_picked();
    g.invoke_send_switch(true);
    assert_eq!((g.get_send_comp(), chosen(&j).len()), (other, 0));
    g.set_send_comp_shown(here);
    g.invoke_send_comp_picked();
    assert_eq!(
        (g.get_send_comp(), g.get_send_switch_to()),
        (here, "".into())
    );

    // Several, one, and several again.
    let to = g.get_send_to();
    g.set_send_to(format!("{to}, 0.001 {to}, 0.002").into());
    g.invoke_send_changed();
    assert!(g.get_send_many() && g.get_send_ready());
    let list = format!("{to}, 0.001\n{to}, 0.002");
    assert_eq!(g.get_send_to(), list.as_str());
    g.invoke_send_toggle_many();
    assert!(!g.get_send_many());
    assert_eq!(
        (g.get_send_to(), g.get_send_amount()),
        (to.clone(), "0.001".into())
    );
    g.set_send_amount("0.003".into());
    g.invoke_send_toggle_many();
    assert_eq!(g.get_send_to(), list.replace("0.001", "0.003").as_str());
    assert!(g.get_send_ready());

    // Without a rate, nothing to review; and none that would overflow.
    g.invoke_send_fee_pick(3);
    assert!(g.get_send_ready(), "from the rate in use");
    for bad in ["", "0", "1e30", "x"] {
        g.set_send_fee_custom(bad.into());
        g.invoke_send_changed();
        assert!(!g.get_send_ready() && !g.get_fee_note().is_empty(), "{bad}");
    }
    g.invoke_send_clear();
    assert!(!g.get_send_many() && g.get_send_to().is_empty());
}

/// Closing the wallet under a review: both windows go, and the signer is
/// told to close it.
#[test]
fn wallet_closed() {
    let mut j = Journey::opened();
    let (review, files) = j.reviewing();
    j.ui.invoke_close_wallet(0);
    j.both_gone(&review, &files);
    j.until("told the signer", |j| j.signer.closed == [1]);
}

/// The BIP48 key of a well-known test seed.
fn bip48_key(words: &str) -> String {
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let (_, s) = gallium_core::wallet::Wallet::from_mnemonic("k", Chain::Mainnet, words, "", &[])
        .expect("seed");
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

/// Wallet → Test backup: the vault's own descriptor is the same vault,
/// another one is not, and what is no setup is said to be none.
#[test]
fn a_saved_setup_is_compared_with_the_vault() {
    let j = Journey::opened();
    let [a, b, c] = [
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
    ]
    .map(bip48_key);
    let vault = |x: &str, y: &str| format!("wsh(sortedmulti(2,{x}/<0;1>/*,{y}/<0;1>/*))");
    let policy =
        gallium_core::multisig::parse_descriptor(&vault(&a, &b), bitcoin::Network::Bitcoin)
            .unwrap();
    j.app.borrow_mut().menu("test-backup");
    assert!(j.app.borrow().test_backup.is_none(), "not a multisig");
    {
        let a = j.app.borrow();
        let mut w = gallium_core::wallet::Wallet::watch_only("Vault", Chain::Mainnet);
        w.add_multisig(policy).unwrap();
        *a.sessions[0].wallet.borrow_mut() = w;
    }
    j.app.borrow_mut().menu("test-backup");
    let d = j
        .app
        .borrow()
        .test_backup
        .as_ref()
        .unwrap()
        .1
        .clone_strong();
    let noted = || {
        let a = j.app.borrow();
        let w = a.sessions[0].wallet.borrow();
        w.checked(Check::Backup).is_some()
    };
    d.invoke_check_text(vault(&a, &c).as_str().into());
    assert!(!noted(), "another vault's");
    for (text, result, differences) in [
        (vault(&a, &b), 1, 0),
        (vault(&b, &a), 1, 0),
        (vault(&a, &c), 2, 2),
        ("nonsense".into(), 3, 1),
    ] {
        d.invoke_check_text(text.as_str().into());
        assert_eq!(d.get_result(), result, "{text}");
        assert_eq!(d.get_differences().row_count(), differences, "{text}");
        assert!(noted(), "{text}");
    }
}

/// A vault is ready only with as many keys as its rule says, takes no
/// more, and an import sets the rule from the file.
#[test]
fn vault_takes_the_keys_its_rule_says() {
    let j = Journey::opened();
    j.app.borrow_mut().open_wizard(false);
    let d = j.app.borrow().wizard.as_ref().unwrap().clone_strong();
    d.set_choice(1);
    d.set_position(2);
    let keys: Vec<String> = [
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
    ]
    .iter()
    .map(|w| bip48_key(w))
    .collect();
    for (i, key) in keys.iter().take(3).enumerate() {
        assert!(!d.get_ms_ready(), "ready with {i} of 3 keys");
        d.invoke_ms_add_key(key.into());
    }
    assert!(d.get_ms_ready(), "{}", d.get_ms_status());
    assert_eq!((d.get_threshold(), d.get_ms_added()), (2, 3));
    d.invoke_ms_add_key(keys[3].as_str().into());
    assert_eq!(d.get_keys(), 3, "a fourth key of three");
    d.invoke_ms_remove(0);
    assert!(!d.get_ms_ready());
    assert_eq!(d.get_ms_status(), "2 of 3 keys added.");

    // Not a descriptor: the keys stay, and the dialog says why.
    d.set_ms_dialog(4);
    d.invoke_ms_paste("nonsense".into());
    assert_eq!((d.get_ms_dialog(), d.get_keys()), (4, 2));
    assert!(d.get_ms_import_error().starts_with("Import: "));
    let text = format!(
        "wsh(sortedmulti(2,{}/<0;1>/*,{}/<0;1>/*))",
        keys[0], keys[1]
    );
    d.invoke_ms_paste(text.into());
    assert_eq!((d.get_ms_dialog(), d.get_position()), (0, 2));
    assert_eq!((d.get_ms_total(), d.get_threshold()), (2, 2));
    // The file does not say where the keys are: each must be said.
    assert!(!d.get_ms_ready());
    assert_eq!(d.get_ms_added(), 0);
    assert!(d.get_ms_status().starts_with("Key 1: say where it is"));
    assert_eq!(d.get_ms_progress(), "0 of 2 keys assigned");
    d.invoke_ms_place(0, 3);
    assert!(!d.get_ms_ready());
    assert_eq!(
        d.get_ms_progress(),
        "1 of 2 keys assigned · Device not checked"
    );
    assert!(d.get_ms_status().starts_with("Key 2: say where it is"));
    d.invoke_ms_place(1, 0);
    assert!(d.get_ms_ready(), "{}", d.get_ms_status());
    assert_eq!(d.get_ms_added(), 2);
    let places: Vec<i32> = d.get_ms_rows().iter().map(|r| r.place).collect();
    assert_eq!(places, [3, 0]);
    // Create is explained for this vault's own devices.
    let note = d.get_ms_create_note();
    assert!(
        !note.contains("Passport") && !note.contains("BitBox02"),
        "{note}"
    );
    d.invoke_ms_place(0, 2);
    d.invoke_ms_place(1, 4);
    // An existing vault's rule is not argued with, and only the device that
    // gave the very key counts as checked.
    let warned = d.get_ms_warnings().row_data(0).unwrap();
    assert!(warned.starts_with("Both signing keys are required. This is a 2-of-2"));
    assert!(d.get_ms_progress().ends_with("Neither device checked"));
    let read = |key: &str| {
        let mut a = j.app.borrow_mut();
        a.ms_dev_key(0, 0, key.into());
        a.ms_checks().len()
    };
    assert_eq!(read(&keys[2]), 0);
    let row = d.get_ms_rows().row_data(0).unwrap();
    assert!(row.failed && !row.unread && row.status.contains("gave another key"));
    d.invoke_ms_place(0, 2);
    assert_eq!(read(&keys[0]), 1);
    assert!(d.get_ms_progress().ends_with("1 of 2 devices checked"));
    // Said to be elsewhere after all: nothing was checked.
    d.invoke_ms_place(0, 0);
    assert_eq!(j.app.borrow().ms_checks().len(), 0);
    d.invoke_ms_place(0, 2);
    let note = d.get_ms_create_note();
    assert!(
        note.contains("QR codes for Passport") && note.contains("BitBox02: asked"),
        "{note}"
    );

    // Reading a key is declined: that key is the next step, not the empty
    // place after it, and it says what happened.
    j.app.borrow_mut().ms.truncate(1);
    {
        let mut a = j.app.borrow_mut();
        a.ms[0] = MsRow {
            source: 3,
            busy: true,
            ..Default::default()
        };
        a.ms[0].failed("rejected on the signer".into());
        a.ms_refresh();
    }
    let row = d.get_ms_rows().row_data(0).unwrap();
    assert!(row.failed && !row.ok);
    assert_eq!(row.status, "Rejected on the signer.");
    assert_eq!((d.get_ms_next(), d.get_ms_added()), (0, 0));
    d.invoke_ms_remove(0);
    d.invoke_ms_add_key(keys[0].as_str().into());
    assert_eq!(d.get_ms_next(), 1);
    d.invoke_ms_add_key(keys[1].as_str().into());

    // Copied is not saved, and a copy does not undo a saved file. Another
    // vault is not the one that was kept.
    d.invoke_copy_descriptor();
    assert_eq!(d.get_setup_kept(), 1);
    j.app.borrow().setup_kept("", 2);
    d.invoke_copy_descriptor();
    assert_eq!(d.get_setup_kept(), 2);
    d.set_threshold(1);
    j.app.borrow_mut().ms_refresh();
    assert_eq!(d.get_setup_kept(), 0);
}

/// A wallet with two coins, the second in a new compartment "Apart".
fn with_two_coins() -> (Journey, [OutPoint; 2], CompartmentId) {
    let j = Journey::opened();
    let (coins, apart) = {
        let a = j.app.borrow();
        let mut w = a.sessions[0].wallet.borrow_mut();
        let coins: Vec<OutPoint> = w.utxos().map(|u| u.outpoint).take(2).collect();
        let apart = w.add_compartment("Apart");
        w.set_utxo_compartment(coins[0], 0);
        w.set_utxo_compartment(coins[1], apart);
        ([coins[0], coins[1]], apart)
    };
    j.app.borrow_mut().refresh();
    (j, coins, apart)
}

/// Selected coins that a filter hides are said to be, can be shown, and
/// the freeze of their address is told from their own.
#[test]
fn selected_coins_are_accounted_for() {
    let (j, coins, apart) = with_two_coins();
    let mut a = j.app.borrow_mut();
    let g = j.ui.global::<WalletUi>();
    let wallet = a.sessions[0].wallet.clone();
    a.sessions[0].coins.set_selection(coins);
    a.refresh_coins();
    assert_eq!((g.get_coins_selected(), g.get_coins_hidden()), (2, 0));
    assert_eq!(g.get_coins_shares().row_count(), 2);
    assert_eq!(g.get_coins_selected_note(), "");

    g.set_coins_filter(a.comp_index(apart) + 1);
    a.refresh_coins();
    assert_eq!((g.get_coins_selected(), g.get_coins_hidden()), (2, 1));
    a.coins_show_selected();
    assert_eq!(g.get_coins_hidden(), 0);
    assert_eq!(g.get_coins().row_count(), 2);

    // Its address frozen: neither is offered, they would change nothing.
    let of = |op: &OutPoint| wallet.borrow().utxo(op).unwrap().clone();
    let addr = of(&coins[0]).addr;
    wallet.borrow_mut().set_address_frozen(addr, true);
    a.sessions[0].coins.set_selection([coins[0]]);
    a.refresh_coins();
    let notes = |i| g.get_coins().row_data(i).unwrap().notes;
    assert!(notes(0).starts_with("Address frozen"), "{}", notes(0));
    assert_eq!((g.get_coins_freezable(), g.get_coins_unfreezable()), (0, 0));
    assert_eq!(g.get_coins_by_address(), 1);
    assert!(!g.get_coins_can_spend());
    assert_eq!(g.get_coins_selected_note(), "None of it can be spent now.");
    // Both: its own goes, the address's stays.
    wallet.borrow_mut().set_frozen(coins[0], true);
    a.refresh_coins();
    assert!(notes(0).starts_with("Coin and address frozen"));
    assert_eq!(g.get_coins_unfreezable(), 1);
    a.coins_freeze(false);
    a.refresh_coins();
    assert!(notes(0).starts_with("Address frozen"));
    assert!(of(&coins[0]).frozen);

    // From the coin to that address, whatever was filtered there.
    g.set_addr_search("nothing like it".into());
    a.coins_frozen_addresses();
    assert_eq!(g.get_tab(), TAB_ADDRESSES);
    assert_eq!(g.get_addr_selected_id(), of(&coins[0]).addr as i32);
    assert_eq!(g.get_addr_selected_hidden(), 0);

    a.coins_clear();
    assert_eq!(g.get_coins_kind(), 0);
    assert_eq!(g.get_coins_selected(), 0);
}

/// Coins are searched by what they are called, their address and their
/// outpoint, and the list of states matches what Send would say.
#[test]
fn coins_are_found() {
    let (j, coins, _) = with_two_coins();
    let a = j.app.borrow();
    let g = j.ui.global::<WalletUi>();
    let wallet = a.sessions[0].wallet.clone();
    wallet.borrow_mut().set_tx_label(coins[0].txid, "Bike sold");
    let count = |kind: i32, search: &str| {
        g.set_coins_kind(kind);
        g.set_coins_search(search.into());
        a.refresh_coins();
        g.get_coins().row_count()
    };
    let all = wallet.borrow().utxos().count();
    assert_eq!(count(0, ""), all);
    assert!(!g.get_coins_filtered());
    assert!(count(0, "bike SOLD") >= 1);
    assert!(g.get_coins_filtered());
    assert_eq!(count(0, &coins[1].to_string()), 1);
    let address = {
        let w = wallet.borrow();
        let u = w.utxo(&coins[1]).unwrap();
        w.addr(u.addr).address.to_string()
    };
    assert!(count(0, &address) >= 1);
    assert_eq!(count(0, "nothing like it"), 0);
    wallet.borrow_mut().set_frozen(coins[0], true);
    assert_eq!(count(2, ""), 1);
    let policy = a.policy();
    let free = {
        let w = wallet.borrow();
        w.utxos()
            .filter(|u| w.unavailable(u, &policy).is_none())
            .count()
    };
    assert_eq!(count(1, ""), free);
    assert!(free < all);
}

/// Sorted by any column, both ways, with the same coins.
#[test]
fn coins_are_sorted() {
    let (j, coins, _) = with_two_coins();
    let a = j.app.borrow();
    let g = j.ui.global::<WalletUi>();
    let wallet = a.sessions[0].wallet.clone();
    wallet.borrow_mut().set_tx_label(coins[1].txid, "Aardvark");
    a.refresh_coins();
    let shown = || a.sessions[0].coins.shown();
    let values = || -> Vec<u64> {
        let w = wallet.borrow();
        let of = |op| w.utxo(op).unwrap().txout.value.to_sat();
        shown().iter().map(of).collect()
    };
    let all: std::collections::BTreeSet<_> = shown().into_iter().collect();
    assert!(all.len() > 1);
    assert!(values().is_sorted_by(|x, y| x >= y), "largest first");
    a.coins_sort(3);
    assert!(values().is_sorted());
    for col in [0, 1, 2, 4, 5, 6] {
        a.coins_sort(col);
        assert_eq!(g.get_coins_sort_col(), col);
        assert_eq!(g.get_coins_sort_asc(), col != 4);
        assert_eq!(
            shown()
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>(),
            all
        );
        if col == 0 {
            let title = g.get_coins().row_data(0).unwrap().title;
            assert!(title.contains("Aardvark"), "{title}");
        }
    }
}

/// A compartment made and edited in its window; coins and addresses
/// assigned in theirs, where cancelling changes nothing.
#[test]
fn compartments_in_windows() {
    let (j, coins, apart) = with_two_coins();
    let g = j.ui.global::<WalletUi>();
    let wallet = j.app.borrow().sessions[0].wallet.clone();
    let n = wallet.borrow().compartments().len();

    j.app.borrow_mut().open_compartment(None);
    let d = j.app.borrow().comp_dialog.as_ref().unwrap().clone_strong();
    d.set_name("  Trips ".into());
    d.set_hex("#12345".into());
    d.invoke_save();
    assert_ne!(d.get_error(), "");
    assert_eq!(wallet.borrow().compartments().len(), n);
    d.set_hex("#123456".into());
    d.invoke_hex_edited("#123456".into());
    d.invoke_save();
    let made = wallet.borrow().compartments()[n].clone();
    assert_eq!(
        (made.name.as_str(), made.color),
        ("Trips", [0x12, 0x34, 0x56])
    );
    assert_eq!(g.get_comp_selected(), n as i32);

    j.app.borrow_mut().comp_action(made.id, "edit");
    let d = j.app.borrow().comp_dialog.as_ref().unwrap().clone_strong();
    assert_eq!(d.get_name(), "Trips");
    d.set_name("Travel".into());
    d.invoke_save();
    let now = wallet.borrow().compartments()[n].clone();
    assert_eq!((now.name.as_str(), now.color), ("Travel", made.color));

    let place = |op: &OutPoint| wallet.borrow().utxo(op).unwrap().compartment;
    j.app.borrow().sessions[0].coins.set_selection(coins);
    j.app.borrow_mut().coins_assign();
    let d = j
        .app
        .borrow()
        .assign_dialog
        .as_ref()
        .unwrap()
        .clone_strong();
    press(&d, "Cancel");
    assert_eq!((place(&coins[0]), place(&coins[1])), (0, apart));
    j.app.borrow_mut().coins_assign();
    let d = j
        .app
        .borrow()
        .assign_dialog
        .as_ref()
        .unwrap()
        .clone_strong();
    d.set_chosen(n as i32);
    press(&d, "Assign");
    assert_eq!((place(&coins[0]), place(&coins[1])), (made.id, made.id));

    // The address stays where it was, and says where its coin is.
    let addr = wallet.borrow().utxo(&coins[0]).unwrap().addr;
    assert_ne!(wallet.borrow().addr(addr).compartment, made.id);
    {
        let a = j.app.borrow();
        a.sessions[0].addrs.set_selection([addr]);
        a.refresh_addr_selection(true);
        assert!(g.get_addr_elsewhere().contains("Travel"));
    }
    // To the coins of that address, and paying from where they are.
    j.app.borrow_mut().show_coins_of(addr);
    assert!(
        g.get_coins()
            .iter()
            .any(|c| c.key == coins[0].to_string().as_str())
    );
    assert_eq!(funds::paying(&wallet.borrow(), &coins, 0), made.id);
}

/// What several selected addresses add up to, and what is done to them
/// all; more addresses are never hidden by a filter.
#[test]
fn several_addresses() {
    let (j, coins, _) = with_two_coins();
    let mut a = j.app.borrow_mut();
    let g = j.ui.global::<WalletUi>();
    let wallet = a.sessions[0].wallet.clone();
    let ids: std::collections::BTreeSet<AddrId> = {
        let w = wallet.borrow();
        let first = w.utxo(&coins[0]).unwrap().addr;
        let other = w.addresses().iter().find(|x| x.id != first).unwrap().id;
        [first, other].into()
    };
    a.sessions[0].addrs.set_selection(ids.iter().copied());
    a.refresh_addr_selection(true);
    assert_eq!(g.get_addr_selected_count(), 2);
    assert_eq!(g.get_addr_freezable(), 2);
    assert!(g.get_addr_selected_spendable());
    a.addrs_freeze(true);
    assert!(ids.iter().all(|&i| wallet.borrow().addr(i).frozen));
    a.refresh_addresses();
    a.refresh_addr_selection(false);
    assert_eq!((g.get_addr_freezable(), g.get_addr_unfreezable()), (0, 2));
    g.set_addr_status(crate::models::AddrStatus::FROZEN);
    a.refresh_addresses();
    assert!(g.get_addr_filtered());
    assert!(g.get_addresses().iter().all(|r| r.frozen));

    let before = wallet.borrow().addresses().len();
    a.more_addresses();
    assert!(wallet.borrow().addresses().len() > before);
    assert!(!g.get_addr_filtered() && g.get_addr_show_unused());
}

/// Lists of known addresses: marked and warned of in the Transaction window
/// and the explorer as chosen, and nothing of one that is off.
#[test]
fn known_addresses_are_marked() {
    use crate::settings::ListChoice;
    let mut j = Journey::opened();
    let dir = std::env::temp_dir().join(format!("gallium-lists-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (key, paid, own) = {
        let a = j.app.borrow();
        let s = &a.sessions[0];
        let w = s.wallet.borrow();
        let to = &w.addresses()[0];
        let amount = bitcoin::Amount::from_sat(70_000);
        let mut chain = a.chain.borrow_mut();
        let paid = chain.incoming(&to.spk, amount, ScriptType::P2wpkh);
        (s.key, paid, to.address.to_string())
    };
    j.until("the payment seen", |j| {
        let a = j.app.borrow();
        a.sessions[0].wallet.borrow().tx(&paid).is_some()
    });
    let from = {
        let a = j.app.borrow();
        let w = a.sessions[0].wallet.borrow();
        let flow = w.flow(&paid).unwrap();
        let other = flow.outputs.iter().chain(&flow.inputs);
        let mut other = other.filter_map(|i| i.address.clone());
        other.find(|a| *a != own).expect("someone else's")
    };
    let list = |file: &str, info: &[(&str, &str)], rows: &[(&str, &str, &str)]| {
        gallium_intel::make(&dir.join(file), info, rows).unwrap();
    };
    list(
        "a-shops.db",
        &[("title", "Shops"), ("color", "blue")],
        &[(&from, "Corner shop", ""), (&own, "Me", "")],
    );
    list(
        "b-bad.db",
        &[("title", "Restricted"), ("color", "red"), ("warn", "1")],
        &[(&from, "Somebody", "")],
    );
    std::fs::write(dir.join("c.db"), "no list").unwrap();

    let marks = |of: &[(&str, i32)]| -> Vec<crate::AddrMark> {
        let mark = |(text, tint): &(&str, i32)| crate::AddrMark {
            text: (*text).into(),
            tint: *tint,
        };
        of.iter().map(mark).collect()
    };
    let seen = |j: &Journey, choices: &[ListChoice]| {
        let mut a = j.app.borrow_mut();
        a.use_lists(&dir, choices);
        a.open_tx_of(key, &paid.to_string(), None);
        let d = &a.tx_windows.last().unwrap().dialog;
        let cards: Vec<FlowCard> = d
            .get_outputs()
            .iter()
            .chain(d.get_inputs().iter())
            .collect();
        let of = |addr: &str| {
            let c = cards
                .iter()
                .find(|c| c.qr_text == crate::fmt::shown(addr.to_string()));
            let c = c.expect("drawn");
            (c.marks.iter().collect::<Vec<_>>(), c.mine)
        };
        let warnings: Vec<String> = d.get_warnings().iter().map(|w| w.to_string()).collect();
        let _ = d.hide();
        (of(&from), of(&own), warnings)
    };
    // As the lists suggest themselves: the one that warns comes first.
    let (other, mine, warnings) = seen(&j, &[]);
    assert_eq!(
        other,
        (
            marks(&[("⚠ Restricted: Somebody", 1), ("Shops: Corner shop", 4)]),
            false
        )
    );
    assert_eq!(mine, (marks(&[("Shops: Me", 4)]), true));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("“Restricted”: Somebody."));

    // The explorer marks them too.
    j.ui.global::<WalletUi>()
        .invoke_explore_tx(paid.to_string().into());
    let node = {
        let a = j.app.borrow();
        a.explorers[0].dialog.get_nodes().row_data(0).unwrap()
    };
    assert!(
        node.outputs
            .iter()
            .chain(node.inputs.iter())
            .any(|c| c.marks.iter().any(|m| m.tint == 1))
    );

    // Chosen otherwise: one off, the other another colour and no warning.
    let choice = |file: &str, on, color: &str| ListChoice {
        file: file.into(),
        on,
        color: color.into(),
        warn: false,
    };
    let chosen = [
        choice("a-shops.db", false, "blue"),
        choice("b-bad.db", true, "pink"),
    ];
    let (other, mine, warnings) = seen(&j, &chosen);
    assert_eq!(other, (marks(&[("Restricted: Somebody", 6)]), false));
    assert_eq!(mine, (Vec::new(), true));
    assert!(warnings.is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The explorer from a transaction in History: back along the chain to one
/// that is not the wallet's, on again, and its own back, forward, home and
/// search. The Transaction window has nothing to do with it.
#[test]
fn exploring_the_chain() {
    let mut j = Journey::opened();
    // A payment from someone else, whose coin is on the demo chain too.
    let (key, paid) = {
        let a = j.app.borrow();
        let s = &a.sessions[0];
        let to = s.wallet.borrow().addresses()[0].spk.clone();
        let amount = bitcoin::Amount::from_sat(70_000);
        let paid = a
            .chain
            .borrow_mut()
            .incoming(&to, amount, ScriptType::P2wpkh);
        (s.key, paid)
    };
    j.until("the payment seen", |j| {
        let a = j.app.borrow();
        a.sessions[0].wallet.borrow().tx(&paid).is_some()
    });
    j.ui.global::<WalletUi>()
        .invoke_explore_tx(paid.to_string().into());
    let d = {
        let a = j.app.borrow();
        assert!(a.tx_windows.is_empty());
        a.explorers[0].dialog.clone_strong()
    };
    assert!(d.window().is_visible());
    let paid = SharedString::from(paid.to_string());
    let marked = |at: usize, back: bool| -> Vec<i32> {
        let n = d.get_nodes().row_data(at).expect("drawn");
        let cards = if back { n.inputs } else { n.outputs };
        let marked = cards.iter().filter(|c| c.marked);
        marked.map(|c| c.io).collect()
    };
    let places = || -> Vec<(f32, f32)> { d.get_nodes().iter().map(|n| (n.x, n.y)).collect() };
    let may = |d: &crate::ExplorerDialog| (d.get_can_back(), d.get_can_forward(), d.get_can_home());
    let short = crate::fmt::short;
    assert_eq!(d.get_txid(), paid);
    assert_eq!(d.get_message(), "From your wallet.");
    assert_eq!(may(&d), (false, false, false));
    assert_eq!(places(), [(0.0, 0.0)]);
    assert!(marked(0, true).is_empty() && marked(0, false).is_empty());

    // Its own addresses stand out among the others.
    let outputs = d.get_nodes().row_data(0).unwrap().outputs;
    let own: Vec<bool> = outputs.iter().map(|c| c.mine).collect();
    assert_eq!(own.iter().filter(|m| **m).count(), 1, "{own:?}");

    // The wallet's own new coin is not asked about.
    let w = j.app.borrow().sessions[0].wallet.clone();
    let mine = (0..4)
        .find(|i| {
            let op = OutPoint::new(paid.parse().unwrap(), *i);
            w.borrow().utxo(&op).is_some()
        })
        .expect("a coin");
    press(
        &d,
        &format!(
            "Not spent yet, look again, output {} of {}",
            mine + 1,
            short(&paid)
        ),
    );
    assert!(d.get_message().contains("not spent yet"));
    assert_eq!(d.get_txid(), paid);

    // Back to where its coin came from: outside the wallet. It joins the one
    // there, which stays where it was.
    press(
        &d,
        &format!("Previous transaction, input 1 of {}", short(&paid)),
    );
    j.until("the one before", |_| d.get_txid() != paid);
    let before = d.get_txid();
    assert_eq!(d.get_heading(), "A transaction outside your wallet");
    assert!(d.get_status().starts_with('✓') || d.get_status().contains("of 6"));
    assert_eq!(d.get_nodes().row_count(), 2);
    assert_eq!(places()[0], (0.0, 0.0));
    assert!(places()[1].0 < 0.0, "to the left");
    assert_eq!((marked(1, false), marked(0, true)), (vec![0], vec![0]));
    let links: Vec<_> = d.get_links().iter().collect();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].y0, links[0].y1, "level with each other");
    assert_eq!(may(&d), (true, false, true));

    // Nothing before it on the demo chain: it stays, and says so.
    let earlier = format!("Previous transaction, input 1 of {}", short(&before));
    press(&d, &earlier);
    j.until("said", |_| d.get_problem());
    assert_eq!(d.get_txid(), before);

    // The same arrow hides it, from either end, and shows it again where it
    // was; nothing is asked for that.
    let hidden = || -> Vec<bool> { d.get_nodes().iter().map(|n| n.hidden).collect() };
    let there = places();
    press(
        &d,
        &format!("Hide the previous transaction, input 1 of {}", short(&paid)),
    );
    assert_eq!(hidden(), [false, true]);
    assert_eq!(d.get_txid(), paid);
    assert_eq!(d.get_links().row_count(), 0);
    assert!(marked(0, true).is_empty());
    let asked = j.app.borrow().explorer_lookups();
    press(
        &d,
        &format!("Previous transaction, input 1 of {}", short(&paid)),
    );
    assert_eq!(j.app.borrow().explorer_lookups(), asked);
    assert_eq!((hidden(), places()), (vec![false, false], there.clone()));
    assert_eq!(d.get_links().row_count(), 1);
    press(
        &d,
        &format!("Hide the next transaction, output 1 of {}", short(&before)),
    );
    assert_eq!(hidden(), [true, false], "where it started, too");
    press(&d, "Home");
    assert_eq!((hidden(), places()), (vec![false, false], there));

    assert_eq!(d.get_txid(), paid);
    press(&d, "Back");
    assert_eq!(d.get_txid(), before);
    press(&d, "Forward");
    assert_eq!(d.get_txid(), paid);
    for _ in 0..9 {
        if d.get_can_back() {
            press(&d, "Back");
        }
    }
    assert_eq!(d.get_txid(), paid);
    assert_eq!(may(&d), (false, true, false));

    // A click on a transaction picks it, one beside them nothing.
    let (x, y) = places()[1];
    d.invoke_hit(x + 5.0, y + 5.0);
    assert_eq!(d.get_txid(), before);
    d.invoke_hit(x - 5.0, y - 5.0);
    assert_eq!(d.get_txid(), before);

    // A typed ID: one drawn is gone to, nonsense changes nothing, and one
    // that has nothing to do with the others is drawn apart from them.
    d.set_txid("bc1qnonsense".into());
    press(&d, "Add");
    assert!(d.get_problem());
    d.set_txid(format!(" {paid} ").into());
    press(&d, "Add");
    assert_eq!(d.get_txid(), paid);
    assert!(!d.get_problem());
    let apart = {
        let (old, new) = (paid.as_str(), before.as_str());
        let w = w.borrow();
        let linked = |t: &gallium_core::wallet::WalletTx| {
            let ours = t.txid.to_string();
            let near = |o: &OutPoint| [old, new].contains(&o.txid.to_string().as_str());
            ours == old || ours == new || t.tx.input.iter().any(|i| near(&i.previous_output))
        };
        let ids = w.history().iter().map(|s| s.txid);
        ids.filter_map(|t| w.tx(&t))
            .find(|t| !linked(t))
            .expect("another")
            .txid
            .to_string()
    };
    d.set_txid(apart.as_str().into());
    press(&d, "Add");
    assert_eq!(d.get_txid(), apart.as_str());
    assert_eq!(d.get_nodes().row_count(), 3);
    assert_eq!(d.get_links().row_count(), 1);

    // The wallet's whole history in one tree: nothing lies over anything.
    let all: Vec<String> = {
        let w = w.borrow();
        w.history().iter().map(|s| s.txid.to_string()).collect()
    };
    for t in &all {
        d.set_txid(t.as_str().into());
        press(&d, "Add");
        assert_eq!(d.get_txid(), t.as_str());
    }
    let nodes: Vec<crate::TxNode> = d.get_nodes().iter().collect();
    assert!(nodes.len() >= all.len());
    for (i, a) in nodes.iter().enumerate() {
        for b in &nodes[..i] {
            let apart =
                a.x + a.w <= b.x || b.x + b.w <= a.x || a.y + a.h <= b.y || b.y + b.h <= a.y;
            assert!(apart, "{} over {}", a.id, b.id);
        }
    }

    // A large one: drawn in part, more when asked for, and what is hidden
    // once it is followed. What is below it makes room.
    let of = |inputs: Vec<OutPoint>, outputs: u64| bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: inputs
            .into_iter()
            .map(|previous_output| bitcoin::TxIn {
                previous_output,
                ..Default::default()
            })
            .collect(),
        output: (0..outputs)
            .map(|i| bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1000 + i),
                script_pubkey: w.borrow().addresses()[0].spk.clone(),
            })
            .collect(),
    };
    let coin = |txid, vout| OutPoint::new(txid, vout);
    let far = Txid::from_str(&"7".repeat(64)).unwrap();
    let large = of((0..30).map(|i| coin(far, i)).collect(), 150);
    let next = of(vec![coin(large.compute_txid(), 140)], 1);
    let (l, n) = (
        large.compute_txid().to_string(),
        next.compute_txid().to_string(),
    );
    for t in [large, next] {
        j.app.borrow_mut().explorer_knows(t);
    }
    let first = d.get_nodes().row_count();
    d.set_txid(l.as_str().into());
    press(&d, "Add");
    // Another below it in its column.
    let below = of(vec![coin(far, 99)], 1);
    let b = below.compute_txid().to_string();
    j.app.borrow_mut().explorer_knows(below);
    d.set_txid(b.as_str().into());
    press(&d, "Add");
    let cards = |back: bool| -> Vec<(i32, i32)> {
        let n = d.get_nodes().row_data(first).unwrap();
        let cards = if back { n.inputs } else { n.outputs };
        cards.iter().map(|c| (c.io, c.step)).collect()
    };
    assert_eq!(cards(true).len(), 9);
    assert_eq!(cards(true)[8], (-2, 4));
    assert_eq!(cards(false).len(), 10);
    assert_eq!(cards(false)[8..], [(-2, 4), (-1, 0)]);
    d.set_txid(n.as_str().into());
    press(&d, "Add");
    let links = d.get_links().row_count();
    d.invoke_step(first as i32 + 2, true, 0);
    assert_eq!(d.get_txid(), l.as_str());
    assert_eq!(d.get_links().row_count(), links + 1);
    assert_eq!(cards(false)[8].0, 140);
    for more in [20, 40, 60, 80, 91, 91] {
        d.invoke_step(first as i32, false, -2);
        assert_eq!(cards(false).len(), 9 + more + 2);
        assert!(cards(false).iter().any(|c| c.0 == 140));
        let (a, b) = (
            d.get_nodes().row_data(first).unwrap(),
            d.get_nodes().row_data(first + 1).unwrap(),
        );
        assert_eq!(a.x, b.x);
        assert!(a.y + a.h < b.y, "room for {more} more");
    }
    assert_eq!(cards(false)[100], (-2, 0), "no more than 100");

    // A slow lookup: the rest goes on meanwhile, pressed again it is not
    // asked again, and what it finds joins the tree without moving the view
    // from what was gone to since.
    d.set_txid(l.as_str().into());
    press(&d, "Add");
    let answer = j.app.borrow_mut().explorer_waits(3);
    d.invoke_step(first as i32, false, 3);
    assert_eq!(j.app.borrow().explorer_lookups(), 1);
    assert!(d.get_message().starts_with("Asking "));
    press(&d, "Home");
    let drawn = d.get_nodes().row_count();
    let spender = of(vec![coin(Txid::from_str(&l).unwrap(), 3)], 1);
    let looked = gallium_chain::explore::Looked {
        tx: spender,
        prevouts: vec![None],
        place: gallium_chain::explore::Place::Mempool,
    };
    answer.send(Ok(Found::Tx(looked))).unwrap();
    j.until("it came", |_| d.get_nodes().row_count() > drawn);
    assert_eq!(d.get_txid(), paid);
    assert_eq!(j.app.borrow().explorer_lookups(), 0);
    let cards = d.get_nodes().row_data(first).unwrap().outputs;
    let card = cards.iter().find(|c| c.io == 3).unwrap();
    assert!(card.marked && card.step == 1);

    // Hidden by the one before it, both after it go too, and come back; the
    // one that has nothing to do with them stays.
    let visible = || d.get_nodes().iter().filter(|n| !n.hidden).count();
    let all = visible();
    d.invoke_step(first as i32 + 2, true, 0);
    assert_eq!(visible(), all - 2, "the large one and the other after it");
    assert!(d.get_message().contains("with the one behind it"));
    d.invoke_step(first as i32 + 2, true, 0);
    assert_eq!(visible(), all);

    // A server that would read all the address ever did: the user is asked,
    // and nothing is asked of it without a yes.
    let heavy = |j: &mut Journey| {
        let answer = j.app.borrow_mut().explorer_waits(5);
        answer.send(Ok(Found::Heavy)).unwrap();
        j.until("the question", |_| d.get_question() != "");
        assert!(d.get_question().starts_with("To find what spent this coin"));
    };
    let step = || {
        let cards = d.get_nodes().row_data(first).unwrap().outputs;
        cards.iter().find(|c| c.io == 5).unwrap().step
    };
    d.set_txid(l.as_str().into());
    press(&d, "Add");
    heavy(&mut j);
    press(&d, "Do not ask the server");
    assert_eq!((d.get_question(), step()), ("".into(), 1));
    assert_eq!(j.app.borrow().explorer_lookups(), 0);
    heavy(&mut j);
    // Gone elsewhere, it is not asked any more.
    press(&d, "Home");
    d.set_txid(l.as_str().into());
    press(&d, "Add");
    assert_eq!(d.get_question(), "");
    heavy(&mut j);
    press(&d, "Ask the server");
    assert_eq!(d.get_question(), "");
    j.until("an answer", |j| j.app.borrow().explorer_lookups() == 0);
    assert_eq!(step(), 3, "not spent");

    // Emptied only when that is confirmed; what was on its way then is not
    // drawn when it comes.
    press(&d, "Reset");
    press(&d, "Keep");
    assert_eq!(visible(), all);
    d.set_txid(l.as_str().into());
    press(&d, "Add");
    let answer = j.app.borrow_mut().explorer_waits(4);
    d.invoke_step(first as i32, false, 4);
    press(&d, "Reset");
    press(&d, "Empty it");
    assert_eq!(d.get_nodes().row_count(), 0);
    assert_eq!((d.get_txid(), may(&d)), ("".into(), (false, false, false)));
    assert_eq!(d.get_links().row_count(), 0);
    let late = gallium_chain::explore::Looked {
        tx: of(vec![coin(Txid::from_str(&l).unwrap(), 4)], 1),
        prevouts: vec![None],
        place: gallium_chain::explore::Place::Mempool,
    };
    answer.send(Ok(Found::Tx(late))).unwrap();
    j.until("it came", |j| j.app.borrow().explorer_lookups() == 0);
    assert_eq!(d.get_nodes().row_count(), 0);
    d.set_txid(paid.clone());
    press(&d, "Search");
    assert_eq!((d.get_txid(), places()), (paid.clone(), vec![(0.0, 0.0)]));

    // It goes with its wallet.
    let at = place_of(&j.app.borrow().sessions, key).unwrap();
    j.app.borrow_mut().close_session(at);
    assert!(!d.window().is_visible());
}

/// The explorer from the Tools menu: nothing in it, until an address is
/// looked up and its transactions are added one by one; an address on a card
/// is watched, once that is confirmed.
#[test]
fn exploring_an_address() {
    let mut j = Journey::opened();
    j.app.borrow_mut().menu("explore");
    let d = j.app.borrow().explorers[0].dialog.clone_strong();
    assert!(d.window().is_visible());
    assert_eq!(d.get_nodes().row_count(), 0);
    let look_up = |text: &str, button: &str| {
        d.set_txid(text.into());
        press(&d, button);
    };

    // Of another network, and one never used.
    look_up("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "Search");
    assert!(d.get_problem() && d.get_message().contains("nor a"));
    look_up("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "Search");
    j.until("none", |_| d.get_message().contains("no transactions"));
    assert!(!d.get_problem());

    // An address of the wallet paid twice, and one that is not its own.
    let w = j.app.borrow().sessions[0].wallet.clone();
    for sats in [70_000, 80_000] {
        let to = w.borrow().addresses()[0].spk.clone();
        let amount = bitcoin::Amount::from_sat(sats);
        let chain = j.app.borrow().chain.clone();
        let paid = chain.borrow_mut().incoming(&to, amount, ScriptType::P2wpkh);
        j.until("paid", |_| w.borrow().tx(&paid).is_some());
    }
    let (theirs, own) = {
        let w = w.borrow();
        let own = w.addresses().iter().find(|a| a.tx_count > 1);
        let own = own.expect("one used twice").address.to_string();
        let ids: Vec<Txid> = w.history().iter().map(|s| s.txid).collect();
        let other = ids.iter().find_map(|t| {
            let t = w.tx(t)?;
            let mut out = t.tx.output.iter();
            let o = out.find(|o| w.addr_by_spk(&o.script_pubkey).is_none())?;
            bitcoin::Address::from_script(&o.script_pubkey, w.network()).ok()
        });
        (other.expect("one paid").to_string(), own)
    };

    // The wallet's own is not asked about; its transactions wait to be added.
    look_up(&own, "Search");
    assert_eq!(j.app.borrow().explorer_lookups(), 0);
    assert_eq!(d.get_found(), own.as_str());
    let listed = d.get_found_txs();
    assert!(listed.row_count() > 1);
    assert_eq!(d.get_nodes().row_count(), 0);
    let second = listed.row_data(1).unwrap();
    press(&d, &format!("Add transaction {}", second.id));
    assert_eq!(d.get_nodes().row_count(), 1);
    assert_eq!(crate::fmt::short(&d.get_txid()), second.id.as_str());
    let drawn: Vec<bool> = listed.iter().map(|t| t.drawn).collect();
    assert!(drawn[1] && !drawn[0], "{drawn:?}");
    press(&d, &format!("Show transaction {}", second.id));
    assert_eq!(d.get_nodes().row_count(), 1);
    // Folded away and back, as it was; another look-up opens it.
    press(&d, "Fold the address's transactions away");
    let add = format!("Show transaction {}", second.id);
    let there =
        |d: &crate::ExplorerDialog| ElementHandle::find_by_accessible_label(d, &add).count();
    assert_eq!(there(&d), 0);
    press(&d, "Show the address's transactions");
    assert_eq!(there(&d), 1);
    press(&d, "Fold the address's transactions away");
    look_up(&own, "Add");
    assert!(!d.get_folded());
    press(&d, "Close the address");
    assert_eq!((d.get_found(), listed.row_count()), ("".into(), 0));

    // Somebody else's with one transaction: straight into the picture.
    press(&d, "Reset");
    press(&d, "Empty it");
    look_up(&theirs, "Search");
    j.until("found", |_| {
        d.get_nodes().row_count() == 1 || d.get_found() != ""
    });

    // Watched: asked here first, then by the signer.
    let n = w.borrow().addresses().len();
    let history = || -> Vec<Txid> { w.borrow().history().iter().map(|s| s.txid).collect() };
    let before = history();
    d.invoke_watch(theirs.as_str().into());
    let ask = j.app.borrow().watch.as_ref().unwrap().clone_strong();
    assert!(ask.window().is_visible());
    assert_eq!(ask.get_address(), theirs.as_str());
    assert_eq!(ask.get_wallet(), w.borrow().name.as_str());
    assert_eq!(w.borrow().addresses().len(), n);
    press(&ask, "Watch");
    j.until("watched", |_| w.borrow().addresses().len() == n + 1);
    let spk = bitcoin::Address::from_str(&theirs)
        .unwrap()
        .assume_checked()
        .script_pubkey();
    let id = w.borrow().addr_by_spk(&spk).expect("watched").clone();
    assert_eq!(id.address.to_string(), theirs);
    assert!(ask.get_ok() && ask.get_message().contains("Now watching 1"));
    // Its card says so at once, and is not taken for the wallet's own money.
    let nodes: Vec<crate::TxNode> = d.get_nodes().iter().collect();
    let outputs = nodes
        .iter()
        .flat_map(|n| n.outputs.iter().collect::<Vec<_>>());
    for c in outputs.filter(|c| c.qr_text == theirs.as_str()) {
        assert!(c.addr >= 0 && !c.mine, "{}", c.tag);
        assert_eq!(c.tag, "To a watched address");
    }

    // And not any more, after asking: the wallet is as it was before, what is
    // drawn stays, and what was open beside it keeps its own addresses.
    let own_address = w.borrow().addresses()[0].address.clone();
    let drawn = d.get_nodes().row_count();
    let id = w.borrow().addr_by_spk(&spk).unwrap().id;
    j.app.borrow_mut().addr_action(id, "unwatch");
    let ask = j.app.borrow().watch.as_ref().unwrap().clone_strong();
    assert!(ask.get_remove());
    press(&ask, "Stop watching");
    j.until("not watched", |_| w.borrow().addr_by_spk(&spk).is_none());
    assert!(!ask.window().is_visible());
    assert_eq!(w.borrow().addresses().len(), n);
    assert_eq!(w.borrow().addresses()[0].address, own_address);
    assert_eq!(d.get_nodes().row_count(), drawn);
    let nodes: Vec<crate::TxNode> = d.get_nodes().iter().collect();
    let outputs = nodes
        .iter()
        .flat_map(|n| n.outputs.iter().collect::<Vec<_>>());
    for c in outputs.filter(|c| c.qr_text == theirs.as_str()) {
        assert!(c.addr < 0 && !c.removable, "{}", c.tag);
    }
    // Nothing of it comes back from the chain.
    for _ in 0..5 {
        j.app.borrow_mut().tick();
    }
    assert_eq!(history(), before);
    assert!(w.borrow().addr_by_spk(&spk).is_none());
}

/// A menu opened from the keyboard is about the row it was opened on, though
/// opening it selects that row and the list is drawn anew.
#[test]
fn menus_by_keyboard() {
    use slint::platform::{Key, WindowEvent};
    let (j, ..) = with_two_coins();
    let g = j.ui.global::<WalletUi>();
    let rows = |label: &str| {
        let mut all = ElementHandle::find_by_accessible_label(&j.ui, label);
        let list = all.find(|e| e.accessible_role() == Some(AccessibleRole::List));
        list.unwrap_or_else(|| panic!("no list {label:?}"))
            .query_descendants()
            .match_accessible_role(AccessibleRole::ListItem)
            .find_all()
    };
    let key = |k: Key| {
        let text = SharedString::from(k);
        j.ui.window()
            .dispatch_event(WindowEvent::KeyPressed { text });
    };
    let up = |k: Key| {
        let text = SharedString::from(k);
        j.ui.window()
            .dispatch_event(WindowEvent::KeyReleased { text });
    };
    let choose = |n: usize| {
        for k in [Key::Control, Key::Return] {
            key(k);
        }
        for k in [Key::Return, Key::Control] {
            up(k);
        }
        for k in std::iter::repeat_n(Key::DownArrow, n).chain([Key::Return]) {
            key(k);
            up(k);
        }
    };
    j.ui.window()
        .set_size(slint::LogicalSize::new(1400.0, 900.0));
    let _ = j.ui.show();

    g.set_tab(TAB_ADDRESSES);
    j.app.borrow_mut().refresh();
    let row = g.get_addresses().row_data(1).unwrap();
    assert_ne!(row.id, 0);
    rows("Addresses")[1].invoke_accessible_default_action();
    // After "Show on the signer" and "Copy address".
    choose(3);
    let txs = j.app.borrow().addr_txs.as_ref().map(|d| d.get_address());
    assert_eq!(txs, Some(row.address));

    // On Receive, "Freeze address" is for its row, whatever is selected on
    // the Addresses page.
    g.set_tab(TAB_RECEIVE);
    let wallet = j.app.borrow().sessions[0].wallet.clone();
    let frozen = |id: i32| wallet.borrow().addr(id as usize).frozen;
    let other = {
        let w = wallet.borrow();
        let found = w.addresses().iter().find(|a| a.id != row.id as usize);
        found.unwrap().id as i32
    };
    g.invoke_addr_action(other, "freeze-one".into());
    assert!(frozen(other) && !frozen(row.id));
    g.invoke_addr_action(other, "unfreeze-one".into());
    assert!(!frozen(other));
    // One that is not there.
    g.invoke_addr_action(-1, "txs".into());
}

/// "Explore" in the Transaction window and in the one with an address's
/// transactions: the explorer from that transaction on, in the wallet the
/// window is of, also when another is in front or none is.
#[test]
fn exploring_from_the_windows() {
    let j = Journey::opened();
    let (key, id) = {
        let a = j.app.borrow();
        let w = a.sessions[0].wallet.borrow();
        let used = w.addresses().iter().max_by_key(|a| a.tx_count).unwrap();
        assert!(used.tx_count > 0);
        (a.sessions[0].key, used.id)
    };
    j.app.borrow_mut().open_addr_txs(id);
    let list = j.app.borrow().addr_txs.as_ref().unwrap().clone_strong();
    let on = || {
        ["Explore transaction…", "Open transaction"].map(|name| {
            let mut all = ElementHandle::find_by_accessible_label(&list, name);
            all.find(|e| e.accessible_role() == Some(AccessibleRole::Button))
                .and_then(|e| e.accessible_enabled())
        })
    };
    assert_eq!(on(), [Some(false); 2]);
    list.set_selected(0);
    assert_eq!(on(), [Some(true); 2]);
    let chosen = list.get_rows().row_data(0).unwrap().txid;

    // No wallet in front.
    let front = std::mem::replace(&mut j.app.borrow_mut().active, usize::MAX);
    assert!(j.app.borrow().session().is_none());
    press(&list, "Explore transaction…");
    press(&list, "Open transaction");
    let window = {
        let a = j.app.borrow();
        assert_eq!((a.explorers.len(), a.tx_windows.len()), (1, 1));
        assert_eq!(a.explorers[0].wallet, key);
        assert_eq!(a.explorers[0].dialog.get_txid(), chosen);
        a.tx_windows[0].dialog.clone_strong()
    };
    assert_eq!(window.get_txid(), chosen);
    press(&window, "Explore…");
    let a = j.app.borrow();
    assert_eq!(a.explorers.len(), 2);
    assert_eq!(a.explorers[1].wallet, key);
    assert_eq!(a.explorers[1].dialog.get_txid(), chosen);
    drop(a);
    j.app.borrow_mut().active = front;
}

/// A right click selects its row before the menu opens, as the items go by
/// the selection; one of several selected keeps them.
#[test]
fn menus_by_right_click() {
    use slint::platform::{Key, PointerEventButton, WindowEvent};
    let (j, coins, _) = with_two_coins();
    let g = j.ui.global::<WalletUi>();
    j.ui.window()
        .set_size(slint::LogicalSize::new(1400.0, 900.0));
    let _ = j.ui.show();
    let right_click = |list: &str, n: usize| {
        let mut all = ElementHandle::find_by_accessible_label(&j.ui, list);
        let list = all.find(|e| e.accessible_role() == Some(AccessibleRole::List));
        let rows = list.unwrap().query_descendants();
        let rows = rows.match_accessible_role(AccessibleRole::ListItem);
        let at = rows.find_all()[n].absolute_position();
        let position = slint::LogicalPosition::new(at.x + 200.0, at.y + 5.0);
        let button = PointerEventButton::Right;
        let w = j.ui.window();
        w.dispatch_event(WindowEvent::PointerMoved { position });
        w.dispatch_event(WindowEvent::PointerPressed { position, button });
        w.dispatch_event(WindowEvent::PointerReleased { position, button });
    };
    let choose = |n: usize| {
        for k in std::iter::repeat_n(Key::DownArrow, n).chain([Key::Return]) {
            let text = SharedString::from(k);
            let w = j.ui.window();
            w.dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
            w.dispatch_event(WindowEvent::KeyReleased { text });
        }
    };
    let close = || {
        let text = SharedString::from(Key::Escape);
        let w = j.ui.window();
        w.dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
        w.dispatch_event(WindowEvent::KeyReleased { text });
    };

    g.set_tab(TAB_ADDRESSES);
    j.app.borrow_mut().refresh();
    let id = |n: usize| g.get_addresses().row_data(n).unwrap().id as usize;
    let addrs = j.app.borrow().sessions[0].addrs.clone();
    let picked = || addrs.selected.borrow().iter().copied().collect::<Vec<_>>();
    addrs.set_selection([id(0)]);
    j.app.borrow().refresh_addr_selection(true);
    right_click("Addresses", 1);
    assert_eq!(picked(), [id(1)]);
    choose(3);
    let txs = j.app.borrow().addr_txs.as_ref().map(|d| d.get_address());
    assert_eq!(txs, Some(g.get_addresses().row_data(1).unwrap().address));
    addrs.set_selection([id(0), id(1)]);
    j.app.borrow().refresh_addr_selection(true);
    right_click("Addresses", 1);
    assert_eq!(picked().len(), 2);
    close();

    g.set_tab(TAB_COINS);
    j.app.borrow_mut().refresh();
    let shown = j.app.borrow().sessions[0].coins.clone();
    let of = |n: usize| shown.shown()[n];
    assert!(shown.shown().len() >= coins.len());
    shown.set_selection([of(0)]);
    j.app.borrow().refresh_coin_selection();
    right_click("Coins", 1);
    let picked: Vec<OutPoint> = shown.selected.borrow().iter().copied().collect();
    assert_eq!(picked, [of(1)]);
}

/// A wallet whose last address is not watched any more: every page opens,
/// and its explorer works.
#[test]
fn an_empty_wallet() {
    let j = Journey::opened();
    let txid = {
        let a = j.app.borrow();
        let w = a.sessions[0].wallet.clone();
        let txid = w.borrow().history()[0].txid;
        *w.borrow_mut() = Wallet::watch_only("empty", CHAIN);
        w.borrow_mut().demo = true;
        txid
    };
    let g = j.ui.global::<WalletUi>();
    j.app.borrow_mut().addr_clear();
    for tab in 0..=5 {
        g.set_tab(tab);
        j.app.borrow_mut().refresh();
    }
    assert_eq!(g.get_addresses().row_count(), 0);
    assert!(!g.get_recv_has_address());
    g.invoke_recv_new();
    g.set_send_to("tb1qkwkvwl7gescz4mdwk6wa86vfh999v5da5y6w24".into());
    g.set_send_amount("0.001".into());
    g.invoke_send_pay();
    assert_ne!(g.get_send_error(), "");
    j.app.borrow_mut().menu("explore");
    let d = j.app.borrow().explorers[0].dialog.clone_strong();
    d.set_txid(txid.to_string().into());
    press(&d, "Search");
    j.app.borrow_mut().tick();
    assert_eq!(d.get_nodes().row_count(), 1);
}
