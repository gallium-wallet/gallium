//! The signer's windows as a screen reader and the keyboard meet them:
//! every control has a name, every page is said, and nothing can be
//! approved through the accessibility interface, which other programs may
//! use too.

use std::cell::Cell;
use std::rc::Rc;

use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementQuery, ElementRoot};
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{
    ComponentHandle, LogicalPosition, Model, ModelRc, PhysicalSize, SharedString, VecModel,
};

use crate::*;

fn vm<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(v))
}

fn open<T: ComponentHandle>(w: &T) {
    w.show().unwrap();
    w.window().set_size(PhysicalSize::new(900, 1600));
}

fn key_down(w: &SignerWindow, key: impl Into<SharedString>) {
    w.window()
        .dispatch_event(WindowEvent::KeyPressed { text: key.into() });
}

fn press(w: &SignerWindow, key: impl Into<SharedString>) {
    let text: SharedString = key.into();
    key_down(w, text.clone());
    w.window().dispatch_event(WindowEvent::KeyReleased { text });
}

/// Lets `n` frames of 16 ms go by.
fn tick(n: u32) {
    for _ in 0..n {
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(16));
    }
}

/// Every element with one of the roles a user acts on.
fn controls(w: &(impl ElementRoot + ComponentHandle)) -> Vec<ElementHandle> {
    ElementQuery::from_root(w)
        .match_descendants()
        .match_predicate(|e| {
            matches!(
                e.accessible_role(),
                Some(
                    AccessibleRole::Button
                        | AccessibleRole::Checkbox
                        | AccessibleRole::Combobox
                        | AccessibleRole::List
                        | AccessibleRole::ListItem
                        | AccessibleRole::RadioButton
                        | AccessibleRole::Tab
                        | AccessibleRole::Switch
                        | AccessibleRole::TextInput
                )
            )
        })
        .find_all()
}

fn all_named(w: &(impl ElementRoot + ComponentHandle), what: &str) -> usize {
    let all = controls(w);
    for e in &all {
        assert!(
            e.accessible_label().is_some_and(|l| !l.trim().is_empty()),
            "{what}: a {:?} without a name: {:?} {:?}",
            e.accessible_role(),
            e.type_name(),
            e.id()
        );
    }
    all.len()
}

/// The signer showing `pages`, and how often it was answered: confirmed,
/// rejected.
fn signer(pages: Vec<Page>) -> (SignerWindow, Rc<Cell<(u32, u32)>>) {
    let w = SignerWindow::new().unwrap();
    w.set_phrase("calm river".into());
    w.set_pages(spoken::pages(pages));
    let answers = Rc::new(Cell::new((0, 0)));
    w.on_confirmed({
        let a = answers.clone();
        move || a.set((a.get().0 + 1, a.get().1))
    });
    w.on_rejected({
        let a = answers.clone();
        move || a.set((a.get().0, a.get().1 + 1))
    });
    open(&w);
    (w, answers)
}

fn page_of(kind: i32) -> Page {
    Page {
        kind,
        title: "TITLE".into(),
        big: "Big".into(),
        body: "Body".into(),
        ..Default::default()
    }
}

/// What is said for the page shown.
fn said(w: &SignerWindow) -> String {
    let live = ElementQuery::from_root(w)
        .match_descendants()
        .match_predicate(|e| {
            e.accessible_live_region()
                .is_some_and(|l| l != i_slint_backend_testing::AccessibleLiveness::Off)
        })
        .find_all();
    let say = live[0].accessible_label().unwrap();
    // One item can stand for several elements (merged by the compiler).
    for e in &live {
        assert_eq!(e.accessible_label().unwrap(), say, "one text is announced");
        assert!(e.size().width > 0.0 && e.size().height > 0.0);
    }
    say.into()
}

#[test]
fn every_page_is_said_and_its_controls_named() {
    i_slint_backend_testing::init_no_event_loop();
    let (w, _) = signer(vec![page_of(0)]);
    for kind in 0..=14 {
        w.set_pages(spoken::pages(vec![page_of(kind)]));
        assert!(said(&w).contains("Body") || kind == 8, "{kind}");
        // ✓, ✕, menu, minimize, off.
        assert!(all_named(&w, &format!("page {kind}")) >= 5);
        // A page change gives the keyboard back to the buttons.
        tick(1);
    }
    w.set_pages(spoken::pages(vec![page_of(0), page_of(4)]));
    tick(1);
    assert_eq!(
        said(&w),
        "TITLE. Big. Body. Page 1 of 2. Enter for the next page. Escape cancels."
    );
    press(&w, Key::Return);
    assert_eq!(
        said(&w),
        "TITLE. Big. Body. Page 2 of 2. Hold Enter to sign. Escape goes back."
    );
    // The password itself is not part of what is said.
    w.set_page(0);
    w.set_pages(spoken::pages(vec![page_of(5)]));
    w.set_password("secret".into());
    assert!(said(&w).contains("Security phrase: calm river"));
    assert!(!said(&w).contains("secret"));
}

/// The first run's question: ✓ and ✕ are said as the answers they are.
#[test]
fn a_question_is_answered_yes_or_no() {
    i_slint_backend_testing::init_no_event_loop();
    let (w, answers) = signer(vec![crate::device::reader_page()]);
    let say = said(&w);
    assert!(say.starts_with("SCREEN READER. Do you use one?"), "{say}");
    assert!(say.ends_with("Enter for yes. Escape for no."), "{say}");
    press(&w, Key::Escape);
    assert_eq!(answers.get(), (0, 1));
    press(&w, Key::Return);
    assert_eq!(answers.get(), (1, 1));
}

/// Whatever another program presses, no request is answered.
#[test]
fn the_accessibility_interface_answers_nothing() {
    i_slint_backend_testing::init_no_event_loop();
    for kind in 0..=14 {
        let (w, answers) = signer(vec![Page {
            choices: vm(vec![Choice {
                title: "First".into(),
                detail: "".into(),
            }]),
            ..page_of(kind)
        }]);
        w.on_choose(|_| panic!("a choice was made"));
        w.on_submit_password(|_| panic!("a password was sent"));
        w.on_word_entered(|_| panic!("a word was entered"));
        w.on_key(|_| panic!("a key was pressed"));
        for e in ElementQuery::from_root(&w).match_descendants().find_all() {
            e.invoke_accessible_default_action();
            tick(6);
        }
        assert_eq!(answers.get(), (0, 0), "page kind {kind}");
    }
}

#[test]
fn signing_takes_enter_held() {
    i_slint_backend_testing::init_no_event_loop();
    let (w, answers) = signer(vec![page_of(4)]);
    press(&w, Key::Return);
    tick(200);
    assert_eq!(answers.get(), (0, 0), "a short press does not sign");
    key_down(&w, Key::Return);
    tick(200);
    assert_eq!(answers.get(), (1, 0));
}

/// A press on the device body starts moving the window, and the system may
/// keep the release: the buttons still work after it.
#[test]
fn buttons_work_after_a_press_on_the_body() {
    i_slint_backend_testing::init_no_event_loop();
    let (w, _) = signer(vec![page_of(0)]);
    let drags = Rc::new(Cell::new(0));
    w.on_start_drag({
        let (weak, d) = (w.as_weak(), drags.clone());
        move || {
            d.set(d.get() + 1);
            drag(&weak.unwrap());
        }
    });
    let off = Rc::new(Cell::new(0));
    w.on_power({
        let o = off.clone();
        move || o.set(o.get() + 1)
    });
    let button = controls(&w)
        .into_iter()
        .find(|e| {
            e.accessible_label()
                .is_some_and(|l| l == "Switch the signer off")
        })
        .unwrap();
    let (at, size) = (button.absolute_position(), button.size());
    let middle = LogicalPosition::new(at.x + size.width / 2.0, at.y + size.height / 2.0);
    // Between the button and the screen.
    let body = LogicalPosition::new(middle.x, at.y + size.height + 5.0);
    let left = PointerEventButton::Left;
    let send = |e| w.window().dispatch_event(e);
    for n in 1..=2 {
        send(WindowEvent::PointerMoved { position: body });
        send(WindowEvent::PointerPressed {
            position: body,
            button: left,
        });
        assert_eq!(drags.get(), n, "the body moves the window");
        tick(1);
        assert_eq!(off.get(), n - 1, "the press on the body clicks nothing");
        send(WindowEvent::PointerMoved { position: middle });
        send(WindowEvent::PointerPressed {
            position: middle,
            button: left,
        });
        send(WindowEvent::PointerReleased {
            position: middle,
            button: left,
        });
        tick(1);
        assert_eq!(off.get(), n, "the button is clicked");
    }
}

/// Letters of the signer's own keyboard and of the real one, in turn: each
/// goes to the end, and so does the cursor.
#[test]
fn both_keyboards_type_in_one_order() {
    i_slint_backend_testing::init_no_event_loop();
    for kind in [5, 8] {
        let (w, _) = signer(vec![page_of(kind)]);
        w.set_layout(vm(vec![vm(vec!["x".into()]), vm(vec!["q".into()])]));
        let text = move |w: &SignerWindow| match kind {
            5 => w.get_password(),
            _ => w.get_word(),
        };
        // As the signer does it (`pipe.rs`, `Device::seed_key`).
        w.on_key({
            let weak = w.as_weak();
            move |k| {
                let w = weak.unwrap();
                let t = text(&w) + &k;
                match kind {
                    5 => w.set_password(t),
                    _ => w.set_word(t),
                }
            }
        });
        tick(40);
        let reject = controls(&w)
            .into_iter()
            .find(|e| {
                e.accessible_label()
                    .is_some_and(|l| l == "Cancel: press Escape")
            })
            .unwrap()
            .absolute_position();
        // The first key of the second row, from the places in `Device`.
        let position = LogicalPosition::new(reject.x - 58.0 + 30.0, reject.y - 384.0 + 526.0);
        let button = PointerEventButton::Left;
        for want in ["q", "qé", "qéq", "qéqb"] {
            if want.ends_with('q') {
                let send = |e| w.window().dispatch_event(e);
                send(WindowEvent::PointerMoved { position });
                send(WindowEvent::PointerPressed { position, button });
                send(WindowEvent::PointerReleased { position, button });
            } else {
                press(&w, want.chars().last().unwrap());
            }
            tick(1);
            assert_eq!(text(&w), want, "page kind {kind}");
        }
    }
}

#[test]
fn choices_by_keyboard() {
    i_slint_backend_testing::init_no_event_loop();
    let (w, answers) = signer(vec![Page {
        choices: vm((1..=9)
            .map(|i| Choice {
                title: format!("Choice {i}").into(),
                detail: "about it".into(),
            })
            .collect()),
        ..page_of(14)
    }]);
    let chosen = Rc::new(Cell::new(-1));
    w.on_choose({
        let c = chosen.clone();
        move |i| c.set(i)
    });
    assert!(said(&w).contains("9 choices"), "{}", said(&w));
    press(&w, Key::Return);
    assert_eq!(chosen.get(), -1, "none is chosen before one is gone to");
    for _ in 0..12 {
        press(&w, Key::DownArrow);
    }
    assert_eq!(said(&w), "Choice 9. about it");
    press(&w, Key::UpArrow);
    press(&w, Key::Return);
    assert_eq!(chosen.get(), 7);
    assert_eq!(answers.get(), (0, 0));
    press(&w, Key::Escape);
    assert_eq!(answers.get(), (0, 1));
}

fn control(w: &(impl ElementRoot + ComponentHandle), name: &str) -> ElementHandle {
    controls(w)
        .into_iter()
        .find(|e| e.accessible_label().is_some_and(|l| l == name))
        .unwrap_or_else(|| panic!("no {name}"))
}

/// Escape closes the settings, also once the control that had the keyboard
/// is gone: with its page, or as its row is made anew.
#[test]
fn settings_close_with_escape() {
    i_slint_backend_testing::init_no_event_loop();
    let w = SignerSettings::new().unwrap();
    w.set_wallets(vm(vec!["Savings".into()]));
    let rows = |on| {
        vm(vec![DeviceRow {
            name: "Trezor".into(),
            detail: "Over USB".into(),
            on,
        }])
    };
    w.set_devices(rows(true));
    let closed = Rc::new(Cell::new(0));
    w.on_dismiss({
        let c = closed.clone();
        move || c.set(c.get() + 1)
    });
    w.on_device_on({
        let w = w.as_weak();
        move |_, on| w.unwrap().set_devices(rows(on))
    });
    open(&w);
    let click = |name: &str| {
        let e = control(&w, name);
        let (at, size) = (e.absolute_position(), e.size());
        let position = LogicalPosition::new(at.x + size.width / 2.0, at.y + size.height / 2.0);
        let button = PointerEventButton::Left;
        w.window()
            .dispatch_event(WindowEvent::PointerMoved { position });
        w.window()
            .dispatch_event(WindowEvent::PointerPressed { position, button });
        w.window()
            .dispatch_event(WindowEvent::PointerReleased { position, button });
        tick(1);
    };
    let escape = || {
        let text: SharedString = Key::Escape.into();
        w.window()
            .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
        w.window().dispatch_event(WindowEvent::KeyReleased { text });
        closed.get()
    };
    assert_eq!(escape(), 1);
    click("Most per transaction, in BTC");
    assert_eq!(escape(), 2, "from a field");
    click("Devices");
    assert_eq!(w.get_page(), 1);
    assert_eq!(escape(), 3, "after the field's page");
    click("Trezor");
    assert!(!w.get_devices().row_data(0).unwrap().on);
    assert_eq!(escape(), 4, "after the switch's row");
}

#[test]
fn other_windows_controls_have_names() {
    i_slint_backend_testing::init_no_event_loop();
    let w = SignerSettings::new().unwrap();
    w.set_wallets(vm(vec!["Savings".into()]));
    w.set_devices(vm(vec![DeviceRow {
        name: "Trezor".into(),
        detail: "Over USB".into(),
        on: true,
    }]));
    open(&w);
    w.set_quirks(vm(vec![DeviceRow {
        name: "Version 3 Keycards".into(),
        detail: "A weakness".into(),
        on: false,
    }]));
    // The five sections and Close, and what each page adds.
    for (section, own) in [
        ("Wallet policy", 7),
        ("Devices", 1),
        ("Device quirks", 1),
        ("Camera", 1),
        ("Security", 0),
    ] {
        control(&w, section).invoke_accessible_default_action();
        assert!(all_named(&w, section) >= 6 + own, "{section}");
    }

    let w = SignerApprovals::new().unwrap();
    w.set_rows(vm(vec![ApprovalRow {
        time: "2026-01-02".into(),
        kind: "Transaction".into(),
        wallet: "Savings".into(),
        sent: "0.1".into(),
        summary: "to bc1q".into(),
        ..Default::default()
    }]));
    w.set_selected(0);
    open(&w);
    assert!(all_named(&w, "approvals") >= 6);
    assert!(controls(&w).iter().any(|e| {
        e.accessible_label()
            .is_some_and(|l| l == "2026-01-02, Transaction, Savings, sent 0.1, to bc1q")
    }));

    let w = SignerExport::new().unwrap();
    open(&w);
    assert!(all_named(&w, "export") >= 3);
}
