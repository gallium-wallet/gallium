//! Every window as a screen reader and the keyboard meet it: each control
//! has a name, lists and drawn controls work without a mouse.

use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementQuery, ElementRoot};
use slint::platform::{Key, WindowEvent};
use slint::{ComponentHandle, ModelRc, PhysicalSize, SharedString, VecModel};

use crate::*;

fn vm<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(v))
}

fn names(v: &[&str]) -> ModelRc<SharedString> {
    vm(v.iter().map(|s| SharedString::from(*s)).collect())
}

/// Shows a window at a size that holds all of it.
fn open<T: ComponentHandle>(w: &T) {
    w.show().unwrap();
    w.window().set_size(PhysicalSize::new(1240, 2400));
}

fn press(w: &impl ComponentHandle, key: impl Into<SharedString>) {
    let text: SharedString = key.into();
    w.window()
        .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
    w.window().dispatch_event(WindowEvent::KeyReleased { text });
}

/// A control: something a screen reader has to be able to name.
fn is_control(role: AccessibleRole) -> bool {
    matches!(
        role,
        AccessibleRole::Button
            | AccessibleRole::Checkbox
            | AccessibleRole::Combobox
            | AccessibleRole::List
            | AccessibleRole::ListItem
            | AccessibleRole::RadioButton
            | AccessibleRole::Slider
            | AccessibleRole::Spinbox
            | AccessibleRole::Switch
            | AccessibleRole::Tab
            | AccessibleRole::TextInput
    )
}

/// Checks that every control shown has a name; returns how many there are.
fn all_named(w: &(impl ElementRoot + ComponentHandle), what: &str) -> usize {
    let controls = ElementQuery::from_root(w)
        .match_descendants()
        .match_predicate(|e| e.accessible_role().is_some_and(is_control))
        .find_all();
    for e in &controls {
        assert!(
            e.accessible_label().is_some_and(|l| !l.trim().is_empty()),
            "{what}: a {:?} without a name: {:?} {:?}",
            e.accessible_role(),
            e.type_name(),
            e.id()
        );
    }
    controls.len()
}

fn control(w: &impl ElementRoot, role: AccessibleRole, label: &str) -> ElementHandle {
    ElementHandle::find_by_accessible_label(w, label)
        .find(|e| e.accessible_role() == Some(role))
        .unwrap_or_else(|| panic!("no {role:?} named {label:?}"))
}

fn main_window() -> MainWindow {
    i_slint_backend_testing::init_no_event_loop();
    let w = MainWindow::new().unwrap();
    w.set_wallets(vm(vec![
        WalletTab {
            name: "Savings".into(),
            network: "Mainnet".into(),
            lock: "🔒".into(),
            demo: false,
        },
        WalletTab {
            name: "Test".into(),
            network: "Signet".into(),
            lock: "".into(),
            demo: true,
        },
    ]));
    w.set_signer_text("Signer ready".into());
    w.set_alerts(2);
    let g = w.global::<WalletUi>();
    g.set_compartment_names(names(&["Default"]));
    g.set_compartment_filter_names(names(&["All", "Default"]));
    g.set_history(vm((0..200)
        .map(|i| HistoryRow {
            txid: format!("tx{i}").into(),
            date: "2026-01-02".into(),
            amount: format!("+0.{i}").into(),
            description: format!("Payment {i}").into(),
            ..Default::default()
        })
        .collect()));
    g.set_coins(vm((0..3)
        .map(|i| CoinRow {
            key: format!("coin{i}").into(),
            amount: "0.1".into(),
            address: "bc1q".into(),
            ..Default::default()
        })
        .collect()));
    g.set_addresses(vm((0..3)
        .map(|id| AddrRow {
            id,
            address: format!("bc1q{id}").into(),
            ..Default::default()
        })
        .collect()));
    g.set_addr_selected_id(0);
    g.set_addr_selected_count(1);
    g.set_coins_selected(2);
    g.set_coins_hidden(1);
    g.set_coins_by_address(1);
    g.set_recv_has_address(true);
    g.set_recv_list(vm(vec![RecvRow {
        id: 1,
        address: "bc1q".into(),
        ..Default::default()
    }]));
    g.set_comp_rows(vm(vec![CompRow {
        name: "Default".into(),
        ..Default::default()
    }]));
    g.set_comp_selected(0);
    g.set_send_allow_mixing(true);
    g.set_send_mixing_needed(true);
    open(&w);
    w
}

#[test]
fn main_window_controls_have_names() {
    let w = main_window();
    for tab in 0..6 {
        w.global::<WalletUi>().set_tab(tab);
        // The strip and the bars alone have more than ten.
        assert!(all_named(&w, &format!("tab {tab}")) > 12, "tab {tab}");
    }
    w.set_files(vm(vec![WalletFileRow {
        name: "Savings".into(),
        ..Default::default()
    }]));
    w.set_start_tab(true);
    w.set_start_active(true);
    assert!(all_named(&w, "start screen") > 6);
    control(&w, AccessibleRole::ListItem, "Savings");
}

#[test]
fn drawn_controls_can_be_pressed() {
    let w = main_window();
    let g = w.global::<WalletUi>();
    let send = control(&w, AccessibleRole::Tab, "Send");
    assert_eq!(send.accessible_item_selected(), Some(false));
    send.invoke_accessible_default_action();
    assert_eq!(g.get_tab(), 1);
    assert_eq!(send.accessible_item_selected(), Some(true));

    let closed = std::rc::Rc::new(std::cell::Cell::new(-1));
    w.on_close_wallet({
        let closed = closed.clone();
        move |i| closed.set(i)
    });
    control(&w, AccessibleRole::Button, "Close Test").invoke_accessible_default_action();
    assert_eq!(closed.get(), 1);
    control(&w, AccessibleRole::Tab, "Test, demo, Signet");

    // By keyboard: the first Tab stop is the first wallet's tab.
    let picked = std::rc::Rc::new(std::cell::Cell::new(-1));
    w.on_select_wallet({
        let picked = picked.clone();
        move |i| picked.set(i)
    });
    press(&w, Key::Tab);
    press(&w, Key::Space);
    assert_eq!(picked.get(), 0);
}

#[test]
fn lists_work_by_keyboard() {
    let w = main_window();
    let g = w.global::<WalletUi>();
    let opened = std::rc::Rc::new(std::cell::RefCell::new(String::new()));
    g.on_open_tx({
        let opened = opened.clone();
        move |id| *opened.borrow_mut() = id.into()
    });
    // A screen reader's press selects the row and puts the keyboard there.
    let row = ElementQuery::from_root(&w)
        .match_descendants()
        .match_accessible_role(AccessibleRole::ListItem)
        .find_first()
        .unwrap();
    assert_eq!(
        row.accessible_label().unwrap(),
        "+0.0 BTC, Payment 0, 2026-01-02"
    );
    row.invoke_accessible_default_action();
    assert_eq!(g.get_history_selected(), 0);
    press(&w, Key::DownArrow);
    press(&w, Key::DownArrow);
    press(&w, Key::UpArrow);
    assert_eq!(g.get_history_selected(), 1);
    press(&w, Key::Return);
    assert_eq!(*opened.borrow(), "tx1");
    press(&w, Key::UpArrow);
    press(&w, Key::UpArrow);
    assert_eq!(g.get_history_selected(), 0, "stays in the list");
    // The last row is scrolled into view, so it exists for a screen reader.
    press(&w, Key::End);
    assert_eq!(g.get_history_selected(), 199);
    let last = control(
        &w,
        AccessibleRole::ListItem,
        "+0.199 BTC, Payment 199, 2026-01-02",
    );
    assert_eq!(last.accessible_item_index(), Some(199));
    press(&w, Key::PageUp);
    let i = g.get_history_selected();
    assert!((1..199).contains(&i), "{i}");

    // The buttons above the list say which one is on.
    let pending = control(
        &w,
        AccessibleRole::RadioButton,
        "Show transactions: Pending",
    );
    assert_eq!(pending.accessible_checked(), Some(false));
    pending.invoke_accessible_default_action();
    assert_eq!(g.get_history_kind(), 4);
    assert_eq!(pending.accessible_checked(), Some(true));

    // Coins are ticked with Space; the arrows alone leave the ticks alone.
    g.set_tab(4);
    let picks = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    g.on_coin_pick({
        let picks = picks.clone();
        move |i, mods| picks.borrow_mut().push((i, mods))
    });
    ElementQuery::from_root(&w)
        .match_descendants()
        .match_accessible_role(AccessibleRole::ListItem)
        .find_first()
        .unwrap()
        .invoke_accessible_default_action();
    press(&w, Key::DownArrow);
    press(&w, Key::Space);
    assert_eq!(*picks.borrow(), [(0, 1), (1, 1)]);
}

/// A click on an address's checkbox adds it to those selected, one beside
/// it picks it alone; and the line after a column changes that column alone.
#[test]
fn address_rows_and_columns_by_mouse() {
    use slint::LogicalPosition;
    use slint::platform::PointerEventButton;
    let w = main_window();
    let g = w.global::<WalletUi>();
    g.set_tab(3);
    let picks = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    g.on_addr_pick({
        let picks = picks.clone();
        move |i, mods| picks.borrow_mut().push((i, mods))
    });
    let drag = |x: f32, y: f32, to: f32| {
        let button = PointerEventButton::Left;
        let position = LogicalPosition::new(x, y);
        let end = LogicalPosition::new(to, y);
        w.window()
            .dispatch_event(WindowEvent::PointerMoved { position });
        w.window()
            .dispatch_event(WindowEvent::PointerPressed { position, button });
        w.window()
            .dispatch_event(WindowEvent::PointerMoved { position: end });
        w.window().dispatch_event(WindowEvent::PointerReleased {
            position: end,
            button,
        });
    };
    let row = ElementQuery::from_root(&w)
        .match_descendants()
        .match_accessible_role(AccessibleRole::ListItem)
        .find_first()
        .unwrap();
    let (at, size) = (row.absolute_position(), row.size());
    let y = at.y + size.height / 2.0;
    drag(at.x + 15.0, y, at.x + 15.0);
    drag(at.x + 100.0, y, at.x + 100.0);
    assert_eq!(*picks.borrow(), [(0, 1), (0, 0)]);

    // Only the column before the line changes; those after it keep their
    // width and move along.
    let heads = || {
        [
            "Address",
            "Compartment",
            "Transactions",
            "Balance (BTC)",
            "Path",
        ]
        .map(|name| {
            let name = format!("Sort by {name}");
            let h = control(&w, AccessibleRole::Button, &name);
            (h.absolute_position().x, h.size().width)
        })
    };
    let y = {
        let h = control(&w, AccessibleRole::Button, "Sort by Address");
        h.absolute_position().y + h.size().height / 2.0
    };
    // The line before column `i`, moved by `dx`; what each column did.
    let pull = |i: usize, dx: f32| {
        let before = heads();
        let x = before[i].0 - 6.0;
        drag(x, y, x + dx);
        let after = heads();
        [0, 1, 2, 3, 4].map(|k| {
            let moved = after[k].0 - before[k].0;
            (
                moved.round() as i32,
                (after[k].1 - before[k].1).round() as i32,
            )
        })
    };
    assert_eq!(
        pull(3, -20.0),
        [(0, 0), (0, 0), (0, -20), (-20, 0), (-20, 0)]
    );
    assert_eq!(
        pull(1, -50.0),
        [(0, -50), (-50, 0), (-50, 0), (-50, 0), (-50, 0)]
    );
    // Wider than the window, the last ones are out of sight; back, all are
    // as they were. None gets narrower than can be seen.
    let before = heads();
    let x = before[2].0 - 6.0;
    let compartment = || {
        let h = control(&w, AccessibleRole::Button, "Sort by Compartment");
        (h.absolute_position().x, h.size().width)
    };
    drag(x, y, x + 300.0);
    assert_eq!(compartment(), (before[1].0, before[1].1 + 300.0));
    // The rows reach as far as the last column.
    let wide = w.window().size().width as f32 / w.window().scale_factor();
    assert!(row.size().width > wide, "{} {wide}", row.size().width);
    // The list scrolls sideways to them, its header with it.
    let scroll = |delta_x: f32| {
        let position = LogicalPosition::new(at.x + 100.0, at.y + size.height / 2.0);
        w.window().dispatch_event(WindowEvent::PointerScrolled {
            position,
            delta_x,
            delta_y: 0.0,
        });
    };
    let first = || row.absolute_position().x;
    let (row_at, head_at) = (first(), compartment().0);
    scroll(-100.0);
    assert_eq!(
        (first(), compartment().0),
        (row_at - 100.0, head_at - 100.0)
    );
    scroll(100.0);
    assert_eq!((first(), compartment().0), (row_at, head_at));
    drag(x + 300.0, y, x);
    assert_eq!(heads(), before);
    pull(2, -900.0);
    assert!((compartment().1 - 32.0).abs() < 1.0);
}

/// In a transaction's flow, an address is copied by a right click
/// anywhere on its tile, and below its enlarged QR code; not the fee's.
#[test]
fn flow_addresses_are_copied() {
    i_slint_backend_testing::init_no_event_loop();
    let card = |tag: &str, address: &str| FlowCard {
        tag: tag.into(),
        qr_text: address.into(),
        rows: 2,
        addr: -1,
        ..Default::default()
    };
    macro_rules! copies {
        ($t:ident) => {
            copies!($t, |w, ins, outs| {
                w.set_inputs(ins);
                w.set_outputs(outs);
            })
        };
        ($t:ident, $fill:expr) => {{
            let w = $t::new().unwrap();
            let fill: &dyn Fn(&$t, ModelRc<FlowCard>, ModelRc<FlowCard>) = &$fill;
            let to = vec![card("to", "bc1qto"), card("fee", "")];
            fill(&w, vm(vec![card("from", "bc1qfrom")]), vm(to));
            let copied = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
            w.on_copy({
                let copied = copied.clone();
                move |t| copied.borrow_mut().push(t.into())
            });
            open(&w);
            let click = |at: slint::LogicalPosition, dx: f32, dy: f32, button| {
                let position = slint::LogicalPosition::new(at.x + dx, at.y + dy);
                w.window()
                    .dispatch_event(WindowEvent::PointerPressed { position, button });
                w.window()
                    .dispatch_event(WindowEvent::PointerReleased { position, button });
            };
            use slint::platform::PointerEventButton::{Left, Right};
            let tiles: Vec<_> =
                ElementHandle::find_by_element_type_name(&w, "FlowCardView").collect();
            assert_eq!(tiles.len(), 3);
            // On the QR code and beside it.
            for (tile, address) in [(0, "bc1qfrom"), (1, "bc1qto"), (2, "")] {
                for dx in [30.0, 200.0] {
                    click(tiles[tile].absolute_position(), dx, 30.0, Right);
                    press(&w, Key::DownArrow);
                    press(&w, Key::Return);
                    let got = std::mem::take(&mut *copied.borrow_mut());
                    let want: &[&str] = if address.is_empty() { &[] } else { &[address] };
                    assert_eq!(got, want, "{} {tile} {dx}", stringify!($t));
                }
            }
            click(tiles[1].absolute_position(), 30.0, 30.0, Left);
            let b = control(&w, AccessibleRole::Button, "Copy address");
            // Its place is told within the popup, which is as high as the
            // tile and 300 px wide in the middle of the flow.
            let (from, to) = (tiles[0].absolute_position(), tiles[1].absolute_position());
            let middle = (from.x + to.x + tiles[1].size().width) / 2.0;
            let popup = slint::LogicalPosition::new(middle - 150.0, to.y);
            let at = b.absolute_position();
            click(popup, at.x + 10.0, at.y + 10.0, Left);
            assert_eq!(*copied.borrow(), ["bc1qto"], "{}", stringify!($t));
        }};
    }
    copies!(TxDialog);
    copies!(ExplorerDialog, |w, inputs, outputs| {
        let node = TxNode {
            w: 1008.0,
            h: 212.0,
            inputs,
            outputs,
            ..Default::default()
        };
        w.set_right(node.w);
        w.set_bottom(node.h);
        w.set_nodes(vm(vec![node.clone()]));
        w.invoke_reveal(node, 100.0, false);
    });
    copies!(ReviewDialog);
}

/// The last menu item of an address that is not the wallet's, to watch it, and
/// of one watched, to stop that.
#[test]
fn flow_addresses_are_watched() {
    i_slint_backend_testing::init_no_event_loop();
    let card = |address: &str, addr| FlowCard {
        qr_text: address.into(),
        rows: 2,
        addr,
        ..Default::default()
    };
    macro_rules! watches {
        ($t:ident, $fill:expr) => {{
            let w = $t::new().unwrap();
            let fill: &dyn Fn(&$t, ModelRc<FlowCard>, ModelRc<FlowCard>) = &$fill;
            let watched = FlowCard {
                removable: true,
                ..card("bc1qwatched", 4)
            };
            let to = vec![card("bc1qown", 3), watched, card("", -1)];
            fill(&w, vm(vec![card("bc1qtheirs", -1)]), vm(to));
            let asked = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
            w.on_watch({
                let asked = asked.clone();
                move |t| asked.borrow_mut().push(t.into())
            });
            open(&w);
            let tiles: Vec<_> =
                ElementHandle::find_by_element_type_name(&w, "FlowCardView").collect();
            assert_eq!(tiles.len(), 4);
            for (tile, n) in tiles.iter().zip([2, 2, 3, 2]) {
                let at = tile.absolute_position();
                let position = slint::LogicalPosition::new(at.x + 30.0, at.y + 30.0);
                let button = slint::platform::PointerEventButton::Right;
                w.window()
                    .dispatch_event(WindowEvent::PointerPressed { position, button });
                w.window()
                    .dispatch_event(WindowEvent::PointerReleased { position, button });
                // The last item: after "Show in Addresses" for one watched.
                for _ in 0..n {
                    press(&w, Key::DownArrow);
                }
                press(&w, Key::Return);
            }
            assert_eq!(
                *asked.borrow(),
                ["bc1qtheirs", "bc1qwatched"],
                "{}",
                stringify!($t)
            );
        }};
    }
    watches!(TxDialog, |w, inputs, outputs| {
        w.set_inputs(inputs);
        w.set_outputs(outputs);
    });
    watches!(ExplorerDialog, |w, inputs, outputs| {
        let node = TxNode {
            w: 1008.0,
            h: 212.0,
            inputs,
            outputs,
            ..Default::default()
        };
        w.set_right(node.w);
        w.set_bottom(node.h);
        w.set_nodes(vm(vec![node.clone()]));
        w.invoke_reveal(node, 100.0, false);
    });
}

/// The explorer's arrows say which input or output of which transaction they
/// are of, and the mouse finds them where they are drawn, at any zoom; the
/// view is dragged, scrolled and zoomed around the pointer.
#[test]
fn explorer_tree() {
    i_slint_backend_testing::init_no_event_loop();
    let w = ExplorerDialog::new().unwrap();
    w.set_glide_time(0);
    let cards = |n: i32| {
        let card = |io| FlowCard {
            io,
            step: 1,
            rows: 2,
            addr: -1,
            ..Default::default()
        };
        vm((0..n).map(card).collect::<Vec<_>>())
    };
    // As `app::explore` measures them: 72 px a card, 8 px between.
    let node = |id: &str, x: f32, n: i32| TxNode {
        id: id.into(),
        x,
        w: 1008.0,
        h: 52.0 + n as f32 * 80.0,
        inputs: cards(1),
        outputs: cards(n),
        ..Default::default()
    };
    let nodes = [node("aaaa", 0.0, 3), node("bbbb", 1168.0, 2)];
    w.set_right(1168.0 + 1008.0);
    w.set_bottom(nodes[0].h);
    w.set_nodes(vm(nodes.to_vec()));
    let steps = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    w.on_step({
        let steps = steps.clone();
        move |at, back, io| steps.borrow_mut().push((at, back, io))
    });
    let hits = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    w.on_hit({
        let hits = hits.clone();
        move |x, y| hits.borrow_mut().push((x, y))
    });
    open(&w);
    w.window().set_size(slint::LogicalSize::new(1000.0, 700.0));
    let button = slint::platform::PointerEventButton::Left;
    let at = |x, y| slint::LogicalPosition::new(x, y);
    let send = |e| w.window().dispatch_event(e);
    let middle = |e: &ElementHandle| {
        let (p, s) = (e.absolute_position(), e.size());
        at(p.x + s.width / 2.0, p.y + s.height / 2.0)
    };
    let click = |position| {
        send(WindowEvent::PointerPressed { position, button });
        send(WindowEvent::PointerReleased { position, button });
    };
    let arrow = |name: &str| control(&w, AccessibleRole::Button, name);
    for zoom_out in [false, true] {
        if zoom_out {
            click(middle(&arrow("Zoom out")));
            click(middle(&arrow("Zoom out")));
            assert!((w.get_zoom() - 0.512).abs() < 0.001);
        }
        for (n, back, io, name) in [
            (0, false, 2, "Next transaction, output 3 of aaaa"),
            (1, true, 0, "Previous transaction, input 1 of bbbb"),
            (1, false, 1, "Next transaction, output 2 of bbbb"),
        ] {
            w.invoke_reveal(nodes[n].clone(), 100.0, true);
            click(middle(&arrow(name)));
            assert_eq!(
                steps.borrow_mut().pop(),
                Some((n as i32, back, io)),
                "{name}"
            );
        }
    }
    assert!(
        hits.borrow().is_empty(),
        "an arrow is not a click beside it"
    );

    // The view: what the pointer is on stays there, or goes with it.
    let name = "Previous transaction, input 1 of bbbb";
    w.invoke_reveal(nodes[1].clone(), 100.0, false);
    let place = || middle(&arrow(name));
    let here = place();
    let near = |a: slint::LogicalPosition, x: f32, y: f32| {
        assert!(
            (a.x - x).abs() < 1.5 && (a.y - y).abs() < 1.5,
            "{a:?}, not {x} {y}"
        );
    };
    let scroll = |delta_x, delta_y| {
        send(WindowEvent::PointerScrolled {
            position: here,
            delta_x,
            delta_y,
        });
    };
    scroll(-30.0, 20.0);
    near(place(), here.x - 30.0, here.y + 20.0);
    scroll(30.0, -20.0);
    near(place(), here.x, here.y);
    let ctrl = || SharedString::from(slint::platform::Key::Control);
    for (turn, closer) in [(120.0, true), (-60.0, false)] {
        let before = w.get_zoom();
        send(WindowEvent::KeyPressed { text: ctrl() });
        scroll(0.0, turn);
        send(WindowEvent::KeyReleased { text: ctrl() });
        assert_eq!(w.get_zoom() > before, closer);
        near(place(), here.x, here.y);
    }

    // A drag from the space between the two; a click there is told.
    let from = at(here.x - 50.0, here.y);
    send(WindowEvent::PointerPressed {
        position: from,
        button,
    });
    for by in [10.0, 25.0, 40.0] {
        let position = at(from.x + by, from.y + by);
        send(WindowEvent::PointerMoved { position });
    }
    send(WindowEvent::PointerReleased {
        position: at(from.x + 40.0, from.y + 40.0),
        button,
    });
    near(place(), here.x + 40.0, here.y + 40.0);
    assert!(hits.borrow().is_empty(), "a drag picks nothing");
    click(from);
    let (x, _) = hits.borrow_mut().pop().expect("a click");
    assert!(x > 1008.0 && x < 1168.0, "{x}");

    // The keys, once it was clicked.
    let was = place();
    press(&w, slint::platform::Key::LeftArrow);
    near(place(), was.x + 60.0, was.y);
    press(&w, "0");
    assert!(w.get_zoom() < 0.5, "all of it: {}", w.get_zoom());
    arrow("Previous transaction, input 1 of aaaa");
    arrow("Next transaction, output 2 of bbbb");
}

/// Every kind of sweep offered ends in the sweep (`App::wizard_finish`
/// goes by `sweeping`), a SATSCARD's too: by then its slot is unsealed.
#[test]
fn every_sweep_offered_ends_in_the_sweep() {
    i_slint_backend_testing::init_no_event_loop();
    let w = WalletWizard::new().unwrap();
    w.set_importing(true);
    w.set_sweep_only(true);
    let mut sources = vec![];
    for choice in 0..3 {
        w.set_choice(choice);
        assert!(w.get_sweeping(), "sweep card {choice}");
        sources.push(w.get_source());
    }
    sources.sort();
    assert_eq!(sources, [5, 7, 8]);
    w.set_sweep_only(false);
    w.set_choice(0);
    assert!(!w.get_sweeping());
}

/// Every hardware wallet must be read before Next goes past connecting it.
#[test]
fn next_waits_for_each_device() {
    i_slint_backend_testing::init_no_event_loop();
    let w = WalletWizard::new().unwrap();
    w.set_importing(true);
    w.set_choice(2);
    assert_eq!(w.get_source(), 2);
    for device in 1..=crate::app::MS_DEVICES.len() as i32 {
        w.set_hw_device(device);
        w.set_position(2);
        w.set_seed_ok(false);
        let next = control(&w, AccessibleRole::Button, "Next");
        assert_eq!(next.accessible_enabled(), Some(false), "device {device}");
        w.set_seed_ok(true);
        assert_eq!(next.accessible_enabled(), Some(true), "device {device}");
    }
}

/// An imported key's row that signs elsewhere shows why a device was not
/// taken for it, if one was refused.
#[test]
fn a_refused_device_says_why() {
    i_slint_backend_testing::init_no_event_loop();
    let w = WalletWizard::new().unwrap();
    w.set_choice(1);
    w.set_position(2);
    let elsewhere = "Send the transaction to its holder with Copy PSBT.";
    for (status, shown) in [("", elsewhere), ("cannot sign it", "cannot sign it")] {
        w.set_ms_rows(vm(vec![MsKey {
            source: 2,
            place: 0,
            pasted: true,
            status: status.into(),
            ..Default::default()
        }]));
        let labels: Vec<_> = ElementHandle::find_by_accessible_label(&w, shown).collect();
        assert_eq!(labels.len(), 1, "{shown}");
    }
}

/// The last page of the wizard and the Information window show what brings
/// the wallet back.
#[test]
fn what_restores_the_wallet_is_shown() {
    i_slint_backend_testing::init_no_event_loop();
    let list = "• The seed words.";
    let shown = |n: usize| assert_eq!(n, 1);
    let w = WalletWizard::new().unwrap();
    w.set_restore(list.into());
    let last = (0..8).find(|p| {
        w.set_position(*p);
        w.get_page() == 6
    });
    assert!(last.is_some());
    shown(ElementHandle::find_by_accessible_label(&w, list).count());
    let w = WalletInfoDialog::new().unwrap();
    w.set_page(1);
    w.set_restore(list.into());
    shown(ElementHandle::find_by_accessible_label(&w, list).count());
}

/// Connecting a Trezor, a BitBox02 or a Passport: the steps and the passphrase are in
/// view, the rest is folded until asked for.
#[test]
fn connecting_a_device_in_steps() {
    i_slint_backend_testing::init_no_event_loop();
    let w = WalletWizard::new().unwrap();
    w.show().unwrap();
    w.window().set_size(PhysicalSize::new(1240, 2400));
    let count = |label: &str| ElementHandle::find_by_accessible_label(&w, label).count();
    for (device, step, button, help, key) in [
        (
            1,
            "4. Enter your password on the BitBox02 when it asks.",
            "Read via USB",
            "First time and BitBox02 help",
            "First time: ",
        ),
        (
            2,
            "2. Close Trezor Suite if it is open: it keeps hold of the Trezor.",
            "Read via USB",
            "PIN and Model One help",
            "Model One: ",
        ),
        (
            3,
            "1. Turn Passport on and unlock it with its PIN.",
            "Open camera on the signer",
            "Camera help",
            "Permission: ",
        ),
    ] {
        // New wallet: its own seed and a multisig come first.
        w.set_choice(device + 1);
        assert!((0..8).any(|p| {
            w.set_position(p);
            w.get_page() == 4
        }));
        assert_eq!(count(step), 1, "{step}");
        control(&w, AccessibleRole::Button, button);
        let told = || {
            ElementQuery::from_root(&w)
                .match_predicate(move |e| e.accessible_label().is_some_and(|l| l.starts_with(key)))
                .find_all()
                .len()
        };
        assert_eq!(told(), 0, "folded");
        control(&w, AccessibleRole::Button, &format!("{help}, closed"))
            .invoke_accessible_default_action();
        assert_eq!(told(), 1);
        control(&w, AccessibleRole::Button, &format!("{help}, open"))
            .invoke_accessible_default_action();
        assert_eq!(told(), 0);
        // And by a click on its text, as the mouse does it.
        let fold = control(&w, AccessibleRole::Button, &format!("{help}, closed"));
        let (at, size) = (fold.absolute_position(), fold.size());
        let position = slint::LogicalPosition::new(at.x + 30.0, at.y + size.height / 2.0);
        let button = slint::platform::PointerEventButton::Left;
        w.window()
            .dispatch_event(WindowEvent::PointerPressed { position, button });
        w.window()
            .dispatch_event(WindowEvent::PointerReleased { position, button });
        assert_eq!(told(), 1, "{help}: clicked at {at:?}, {size:?}");
        control(&w, AccessibleRole::Button, &format!("{help}, open"))
            .invoke_accessible_default_action();
    }
}

/// A folded "Advanced" that holds a changed value says the path in use,
/// the warning about a custom path stays, and a vault's passphrase box is
/// not folded away.
#[test]
fn folded_advanced_says_what_is_in_force() {
    i_slint_backend_testing::init_no_event_loop();
    let w = WalletWizard::new().unwrap();
    w.show().unwrap();
    w.window().set_size(PhysicalSize::new(1240, 2400));
    let go = |page| {
        let at = (0..8).find(|p| {
            w.set_position(*p);
            w.get_page() == page
        });
        assert!(at.is_some(), "no page {page}");
    };
    let count = |label: &str| ElementHandle::find_by_accessible_label(&w, label).count();
    let fold = "Advanced: account number and derivation path";
    go(1);
    control(&w, AccessibleRole::Checkbox, fold);
    w.set_account(3);
    let used = format!("{fold} (in use: m/84'/0'/3')");
    control(&w, AccessibleRole::Checkbox, &used);
    assert_eq!(count("Non-standard path"), 0);
    w.set_custom_path("m/84'/0'/7'/0'".into());
    let used = format!("{fold} (in use: m/84'/0'/7'/0')");
    control(&w, AccessibleRole::Checkbox, &used);
    assert_eq!(count("Non-standard path"), 1);
    w.set_choice(1);
    w.set_account(2);
    go(7);
    control(
        &w,
        AccessibleRole::Checkbox,
        "Advanced options (in use: m/48'/0'/2'/2')",
    );
    // A vault's seed asks about a passphrase in its own dialog.
    go(3);
    for pick in [0, 1] {
        w.set_ms_pick(pick);
        w.set_ms_dialog(2);
        control(
            &w,
            AccessibleRole::Checkbox,
            "Use a passphrase (\"25th word\")",
        );
    }
}

/// Every kind of wallet, new, imported or swept, has its steps down the
/// side once chosen, the last one last; every device its steps to connect.
#[test]
fn every_wizard_has_its_steps() {
    i_slint_backend_testing::init_no_event_loop();
    let w = WalletWizard::new().unwrap();
    open(&w);
    let steps = |w: &WalletWizard| -> Vec<String> {
        ElementQuery::from_root(w)
            .match_predicate(|e| {
                e.accessible_label()
                    .is_some_and(|l| l.starts_with("Step ") && l.contains(", "))
            })
            .find_all()
            .iter()
            .map(|e| e.accessible_label().unwrap().to_string())
            .collect()
    };
    for (importing, choices) in [(false, 14), (true, 8)] {
        w.set_importing(importing);
        for choice in 0..choices {
            w.set_choice(choice);
            w.set_position(0);
            assert!(steps(&w).is_empty(), "{importing} {choice}");
            w.set_position(1);
            let first = steps(&w);
            assert!(first[0].ends_with(", current step"), "{first:?}");
            let last = first.len() as i32;
            w.set_position(last);
            assert_eq!(w.get_page(), 6, "{importing} {choice}: {first:?}");
            assert!(steps(&w).last().unwrap().ends_with(", current step"));
        }
    }
    w.set_importing(false);
    for (device, d) in (1..).zip(crate::app::MS_DEVICES) {
        w.set_choice(device + 1);
        w.set_position(2);
        assert_eq!((w.get_device(), w.get_page()), (device, 4));
        for step in ["1. ", "2. ", "3. "] {
            let n = ElementQuery::from_root(&w)
                .match_predicate(move |e| e.accessible_label().is_some_and(|l| l.starts_with(step)))
                .find_all()
                .len();
            assert_eq!(n, 1, "{d}: step {step}");
        }
    }
}

/// The vault's keys page has a place for each key; a dialog takes over
/// from what is behind it, and Escape closes it.
#[test]
fn vault_keys_are_added_in_a_dialog() {
    i_slint_backend_testing::init_no_event_loop();
    let w = WalletWizard::new().unwrap();
    open(&w);
    w.set_choice(1);
    w.set_position(2);
    let add = |n| control(&w, AccessibleRole::Button, &format!("Add key {n}"));
    for n in 1..=3 {
        add(n);
    }
    assert_eq!(
        ElementHandle::find_by_accessible_label(&w, "Add key 4").count(),
        0
    );
    add(1).invoke_accessible_default_action();
    assert_eq!(w.get_ms_dialog(), 1);
    assert_eq!(add(1).accessible_enabled(), Some(false));
    // No open wallet: that source cannot be picked.
    let source = |name| control(&w, AccessibleRole::Button, name);
    assert_eq!(source("Existing wallet").accessible_enabled(), Some(false));
    source("Hardware wallet").invoke_accessible_default_action();
    assert_eq!((w.get_ms_dialog(), w.get_ms_pick()), (2, 3));
    press(&w, slint::platform::Key::Escape);
    assert_eq!(w.get_ms_dialog(), 0);
    assert_eq!(add(1).accessible_enabled(), Some(true));
}

/// The empty space beside a checkbox of the Send panel is not the
/// checkbox: a click there must not tick it.
#[test]
fn send_checkboxes_are_as_wide_as_they_look() {
    let w = main_window();
    let g = w.global::<WalletUi>();
    g.set_tab(1);
    g.set_send_many(false);
    g.set_send_mixing_needed(true);
    let click = |x: f32, y: f32| {
        let position = slint::LogicalPosition::new(x, y);
        let button = slint::platform::PointerEventButton::Left;
        w.window()
            .dispatch_event(WindowEvent::PointerPressed { position, button });
        w.window()
            .dispatch_event(WindowEvent::PointerReleased { position, button });
    };
    for label in [
        "Max",
        "Allow mixing for this transaction",
        "Replaceable (RBF): allows bumping the fee later",
    ] {
        if label.starts_with("Replaceable") {
            // Under a heading.
            assert_eq!(
                ElementHandle::find_by_accessible_label(&w, label).count(),
                0
            );
            control(&w, AccessibleRole::Button, "Advanced options, closed")
                .invoke_accessible_default_action();
        }
        let c = control(&w, AccessibleRole::Checkbox, label);
        let (at, size) = (c.absolute_position(), c.size());
        let before = c.accessible_checked();
        let y = at.y + size.height / 2.0;
        // Its text is at most 13 px a character wide, the box less than 40.
        click(at.x + 40.0 + 13.0 * label.len() as f32, y);
        assert_eq!(c.accessible_checked(), before, "{label}: beside it");
        click(at.x + 8.0, y);
        assert_ne!(c.accessible_checked(), before, "{label}: on it");
    }
}

#[test]
fn wizard_controls_have_names() {
    i_slint_backend_testing::init_no_event_loop();
    for importing in [false, true] {
        let w = WalletWizard::new().unwrap();
        w.set_importing(importing);
        w.set_advanced(true);
        w.set_format_open(true);
        w.set_key_files(names(&["a key file"]));
        w.set_ms_wallets(names(&["Savings"]));
        w.set_ms_from_file(true);
        w.set_ms_drives(names(&["CARD"]));
        w.set_ms_setup_files(names(&["Family · 2 of 3 · a.txt"]));
        w.set_ms_file_note("a note".into());
        w.set_wallets(names(&["Savings"]));
        w.set_satscard_slots(vm(vec![CardSlot {
            name: "Slot 0".into(),
            whole: true,
            ..Default::default()
        }]));
        w.set_ms_rows(vm((0..5)
            .map(|source| MsKey {
                source,
                ..Default::default()
            })
            .chain([MsKey {
                pasted: true,
                ..Default::default()
            }])
            .collect()));
        open(&w);
        // The vault's dialogs: each source, each kind of key, import.
        w.set_choice(1);
        w.set_position(2);
        for dialog in 1..=7 {
            for n in 0..6 {
                w.set_ms_pick(n);
                w.set_ms_edit(n);
                w.set_ms_dialog(dialog);
                all_named(&w, &format!("vault dialog {dialog} {n}"));
            }
        }
        w.set_ms_dialog(0);
        for choice in 0..9 {
            w.set_choice(choice);
            for page in 0..5 {
                w.set_position(page);
                for format in 0..4 {
                    w.set_seed_format(format);
                    all_named(&w, &format!("wizard {importing} {choice} {page} {format}"));
                }
            }
        }
        // A choice is a radio button that can be pressed.
        w.set_choice(0);
        w.set_position(0);
        let cards = ElementQuery::from_root(&w)
            .match_descendants()
            .match_accessible_role(AccessibleRole::RadioButton)
            .find_all();
        assert!(cards.len() > 2);
        assert_eq!(cards[0].accessible_checked(), Some(true));
        cards[1].invoke_accessible_default_action();
        assert_eq!(w.get_choice(), 1);
    }
}

/// The wizard's three lists of hardware wallets have the same order, the
/// untested ones last, and each entry is the device the app takes it for.
#[test]
fn devices_are_listed_untested_last() {
    use gallium_core::types::{device_name, untested};
    i_slint_backend_testing::init_no_event_loop();
    let devices = crate::app::MS_DEVICES;
    assert!(devices.is_sorted_by_key(|d| untested(d)));
    let w = WalletWizard::new().unwrap();
    open(&w);
    // One card can stand for several elements (merged by the compiler).
    let cards = || {
        let mut shown: Vec<String> = Vec::new();
        for e in ElementQuery::from_root(&w)
            .match_descendants()
            .match_accessible_role(AccessibleRole::RadioButton)
            .find_all()
        {
            let label = e.accessible_label().unwrap_or_default().to_string();
            if !shown.contains(&label) {
                shown.push(label);
            }
        }
        shown
    };
    // "Foundation Passport" is "Passport" elsewhere.
    let same = |label: &str, d: &str| {
        let title = label.split(',').next().unwrap_or_default();
        title.ends_with(device_name(d))
    };
    // New wallet: after the seed and the multisig.
    let shown = cards();
    for (i, d) in devices.iter().enumerate() {
        assert!(same(&shown[i + 2], d), "{d}: {shown:?}");
        w.set_choice(i as i32 + 2);
        assert_eq!((w.get_source(), w.get_device()), (2, i as i32 + 1));
    }
    // A multisig's key: picked from the same list, then connected.
    w.set_choice(1);
    w.set_position(2);
    w.set_ms_pick(3);
    for (i, d) in devices.iter().enumerate() {
        w.set_ms_dialog(2);
        let shown = cards();
        assert_eq!(shown.len(), devices.len());
        assert!(same(&shown[i], d), "{d}: {shown:?}");
        control(&w, AccessibleRole::RadioButton, &shown[i]).invoke_accessible_default_action();
        // Picking only selects; Next goes on.
        assert_eq!((w.get_ms_dialog(), w.get_ms_pick_device()), (2, i as i32));
        let next = ElementHandle::find_by_accessible_label(&w, "Next");
        for b in next.collect::<Vec<_>>() {
            b.invoke_accessible_default_action();
        }
        assert_eq!(w.get_ms_dialog(), 5);
    }
    // An imported one's: the same devices between "not here" and the rest.
    w.set_ms_rows(vm(vec![MsKey {
        pasted: true,
        not_tangem: true,
        ..Default::default()
    }]));
    w.set_ms_edit(0);
    w.set_ms_dialog(6);
    let placed = std::rc::Rc::new(std::cell::Cell::new(-1));
    let p = placed.clone();
    w.on_ms_place(move |_, place| p.set(place));
    let shown = cards();
    assert_eq!(shown.len(), devices.len() + 3);
    for (i, d) in devices.iter().enumerate() {
        assert!(same(&shown[i + 1], d), "{d}: {shown:?}");
        w.set_ms_dialog(6);
        w.set_ms_where(-1);
        placed.set(-1);
        control(&w, AccessibleRole::RadioButton, &shown[i + 1]).invoke_accessible_default_action();
        assert_eq!(placed.get(), -1, "{d}: before Done");
        control(&w, AccessibleRole::Button, "Done").invoke_accessible_default_action();
        // Not Tangem, for a key its cards cannot sign with.
        let want = if *d == "tangem" { -1 } else { i as i32 + 2 };
        assert_eq!(placed.get(), want, "{d}");
    }
    // An existing one's accounts.
    w.set_ms_dialog(0);
    w.set_position(1);
    w.set_importing(true);
    w.set_choice(2);
    let shown = cards();
    assert_eq!(shown.len(), devices.len());
    for (label, d) in shown.iter().zip(devices) {
        assert!(same(label, d), "{d}: {shown:?}");
    }
}

/// The Information window answers a button right below it, not at the end
/// of the window.
#[test]
fn information_answers_beside_the_button() {
    i_slint_backend_testing::init_no_event_loop();
    let d = WalletInfoDialog::new().unwrap();
    d.window().set_size(PhysicalSize::new(1240, 3000));
    d.set_has_seed(true);
    d.set_can_add(true);
    d.set_backup("keys".into());
    d.set_export_values(vm(vec![Default::default(), Default::default()]));
    d.set_export_addresses(vm(vec![Default::default(), Default::default()]));
    d.set_keys(vm(vec![Default::default(), Default::default()]));
    d.set_drives(names(&["CARD"]));
    d.set_pay_keys(vm(vec![Default::default()]));
    d.set_pay_places(vm(vec![Default::default()]));
    d.set_pay_open(true);
    d.set_keychains(vm(vec![Default::default(), Default::default()]));
    d.set_message("It worked.".into());
    d.show().unwrap();
    for (multisig, page, name, nth) in [
        (false, 1, "Show seed words on the signer…", 0),
        (true, 1, "Copy descriptor", 0),
        (true, 1, "Save setup file", 0),
        (false, 3, "Copy all", 0),
        (false, 2, "Copy, ", 1),
        (true, 2, "Copy key", 1),
        (true, 2, "Copy descriptor", 0),
        (false, 2, "Add custom path", 0),
        (true, 5, "Copy, ", 0),
        (true, 5, "Copy address", 1),
        (true, 5, "Copy types and paths", 0),
        (true, 5, "Show seed words on the signer…", 0),
    ] {
        d.set_descriptor(if multisig { "wsh(…)" } else { "" }.into());
        d.set_exports(vm(vec![Default::default(); usize::from(page == 5)]));
        d.set_export_at(if page == 5 { 0 } else { -1 });
        d.set_page(page.min(3));
        let button = ElementHandle::find_by_accessible_label(&d, name)
            .nth(nth)
            .expect(name);
        button.invoke_accessible_default_action();
        let said: Vec<_> = ElementHandle::find_by_accessible_label(&d, "It worked.").collect();
        assert_eq!(said.len(), 1, "{name}");
        let below = button.absolute_position().y + button.size().height;
        let gap = said[0].absolute_position().y - below;
        assert!((0.0..40.0).contains(&gap), "{name}: {gap} below");
    }
}

/// Create asks once more when a new vault's setup was neither saved nor
/// copied, and not when it was, or when the vault was imported from it.
#[test]
fn a_vault_without_its_setup_kept_is_asked_about() {
    i_slint_backend_testing::init_no_event_loop();
    let w = WalletWizard::new().unwrap();
    w.window().set_size(PhysicalSize::new(1240, 2400));
    let made = std::rc::Rc::new(std::cell::Cell::new(0));
    let m = made.clone();
    w.on_finish(move || m.set(m.get() + 1));
    let press = |name: &str| {
        control(&w, AccessibleRole::Button, name).invoke_accessible_default_action();
    };
    let keys = |pasted| {
        vm(vec![
            MsKey {
                pasted,
                ok: true,
                ..Default::default()
            };
            3
        ])
    };
    open(&w);
    w.set_choice(1);
    w.set_name("Vault".into());
    w.set_ms_rows(keys(false));
    w.set_position(4);
    press("Create");
    assert_eq!((w.get_ms_dialog(), made.get()), (7, 0));
    press("Create without it");
    assert_eq!((w.get_ms_dialog(), made.get()), (0, 1));
    for (pasted, kept) in [(false, 1), (false, 2), (true, 0)] {
        w.set_ms_rows(keys(pasted));
        w.set_setup_kept(kept);
        let before = made.get();
        press(if pasted { "Import" } else { "Create" });
        assert_eq!((w.get_ms_dialog(), made.get()), (0, before + 1));
    }
}

/// The signing test says how far it is, and closes with Done only once
/// every key has passed.
#[test]
fn signing_test_counts_what_passed() {
    i_slint_backend_testing::init_no_event_loop();
    let d = SigningTestDialog::new().unwrap();
    d.window().set_size(PhysicalSize::new(1240, 2400));
    d.set_fresh(true);
    d.set_threshold(2);
    d.set_rows(vm((0..3)
        .map(|i| TestRow {
            device: format!("Key {i}").into(),
            ..Default::default()
        })
        .collect()));
    d.show().unwrap();
    for (passed, said, button) in [
        (0, "None tested yet · 2 signatures needed to spend", "Skip"),
        (
            2,
            "2 of 3 passed, each by itself · 2 signatures needed to spend",
            "Skip",
        ),
        (
            3,
            "3 of 3 passed, each by itself · 2 signatures needed to spend",
            "Done",
        ),
    ] {
        d.set_passed(passed);
        assert_eq!(
            ElementHandle::find_by_accessible_label(&d, said).count(),
            1,
            "{said}"
        );
        control(&d, AccessibleRole::Button, button);
    }
    control(&d, AccessibleRole::Button, "Test Key 1");
}

#[test]
fn dialog_controls_have_names() {
    i_slint_backend_testing::init_no_event_loop();
    macro_rules! dialog {
        ($t:ident, $fill:expr) => {{
            let w = $t::new().unwrap();
            let fill: &dyn Fn(&$t) = &$fill;
            fill(&w);
            open(&w);
            assert!(all_named(&w, stringify!($t)) > 0, stringify!($t));
        }};
    }
    dialog!(AddressTxDialog, |w| w.set_rows(vm(vec![HistoryRow {
        amount: "0.1".into(),
        ..Default::default()
    }])));
    dialog!(TxDialog, |_| ());
    dialog!(ExplorerDialog, |w| {
        let card = |io, step| FlowCard {
            io,
            step,
            rows: 2,
            ..Default::default()
        };
        w.set_nodes(vm(vec![TxNode {
            heading: "Sent bitcoin".into(),
            w: 1008.0,
            h: 292.0,
            inputs: vm(vec![card(0, 1), card(1, 2)]),
            outputs: vm(vec![card(0, 1), card(1, 3), card(-2, 4), card(-1, 0)]),
            ..Default::default()
        }]));
        w.set_asking(true);
        w.set_found("bc1qfound".into());
        w.set_found_txs(vm(vec![Default::default()]));
    });
    dialog!(CompartmentDialog, |_| ());
    dialog!(AssignDialog, |_| ());
    dialog!(BumpDialog, |_| ());
    dialog!(ReviewDialog, |w| {
        w.set_tools(true);
        w.set_can_edit(true);
    });
    dialog!(CoinPickerDialog, |w| {
        w.set_rows(vm(vec![PickRow {
            title: "Salary".into(),
            amount: "0.1".into(),
            ..Default::default()
        }]));
        w.set_select_text("Select 1 shown".into());
        w.set_hidden("1 selected not shown: show".into());
        w.set_mixed(vm(vec![Default::default(); 2]));
        w.set_allow_mixing(true);
    });
    dialog!(CosignDialog, |w| w
        .set_files(names(&["Choose one of 2 files…"])));
    dialog!(TxFileDialog, |w| w.set_drives(names(&["CARD"])));
    dialog!(TxFileDialog, |w| w.set_signed(true));
    dialog!(MessageDialog, |_| ());
    dialog!(TestBackupDialog, |w| {
        w.set_drives(names(&["KEYS"]));
        w.set_files(names(&["Vault"]));
        w.set_result(2);
        w.set_differences(names(&["Another key"]));
    });
    dialog!(SigningTestDialog, |w| w
        .set_rows(vm(vec![Default::default()])));
    // The last one a destination chosen, on the export page.
    for page in 0..6 {
        dialog!(WalletInfoDialog, |w| {
            w.set_page(if page == 5 { 3 } else { page });
            w.set_export_at(if page == 5 { 0 } else { -1 });
            w.set_exports(vm(vec![crate::ExportTo {
                name: "Electrum".into(),
                ..Default::default()
            }]));
            w.set_export_values(vm(vec![Default::default()]));
            w.set_export_addresses(vm(vec![Default::default()]));
            w.set_keys(vm(vec![Default::default()]));
            w.set_pay_keys(vm(vec![Default::default()]));
            w.set_pay_places(vm(vec![Default::default()]));
            w.set_pay_open(true);
            w.set_can_add(true);
            w.set_has_seed(true);
            w.set_descriptor("wsh(…)".into());
            w.set_checks(vm(vec![Default::default()]));
            w.set_drives(names(&["CARD"]));
            w.set_keychains(vm(vec![Default::default()]));
        });
    }
    dialog!(ImportKeysDialog, |_| ());
    dialog!(WatchDialog, |w| w.set_create(true));
    dialog!(CertDialog, |_| ());
    dialog!(CertsDialog, |w| w.set_rows(vm(vec![CertRow {
        server: "example.org".into(),
        ..Default::default()
    }])));
    dialog!(CertViewDialog, |_| ());
    dialog!(AlertsDialog, |w| {
        w.set_rows(vm(vec![AlertRow {
            text: "Bad data".into(),
            txid: "ab".into(),
            ..Default::default()
        }]));
        w.set_selected(0);
    });
    dialog!(NewWalletDialog, |_| ());
    dialog!(LabelDialog, |_| ());
    dialog!(ShortcutsDialog, |_| ());
    let w = SettingsDialog::new().unwrap();
    w.set_adding(true);
    w.set_notify_shown(true);
    w.set_servers(vm(vec![ServerRow {
        host: "example.org".into(),
        ..Default::default()
    }]));
    w.set_switches(vm(vec![SwitchRow {
        name: "Camera".into(),
        ..Default::default()
    }]));
    w.set_lists(vm(vec![crate::IntelRow {
        title: "Exchanges".into(),
        ..Default::default()
    }]));
    open(&w);
    for page in 0..6 {
        w.set_page(page);
        assert!(all_named(&w, &format!("settings {page}")) > 6);
    }
}

#[test]
fn an_address_is_read_line_by_line() {
    let w = main_window();
    let g = w.global::<WalletUi>();
    g.set_tab(2);
    let lines = crate::app::addr_lines("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", 6);
    let texts: Vec<SharedString> = lines.iter().map(|l| l.text.clone()).collect();
    assert_eq!(texts[0], "bc1q w508 d6qe jxtd g4y5 r3za");
    g.set_recv_lines(vm(lines));
    for t in texts {
        control(&w, AccessibleRole::Text, &t);
    }
}

#[test]
fn escape_closes_dialogs() {
    i_slint_backend_testing::init_no_event_loop();
    macro_rules! escapes {
        ($t:ident, $on:ident, $fill:expr, $closes:expr) => {{
            let w = $t::new().unwrap();
            let fill: fn(&$t) = $fill;
            fill(&w);
            let n = std::rc::Rc::new(std::cell::Cell::new(0));
            w.$on({
                let n = n.clone();
                move || n.set(n.get() + 1)
            });
            open(&w);
            // At once, then from every control Tab reaches.
            for i in 1..=12 {
                press(&w, Key::Escape);
                let want = if $closes { i } else { 0 };
                assert_eq!(n.get(), want, "{} after {} Tabs", stringify!($t), i - 1);
                press(&w, Key::Tab);
            }
        }};
    }
    escapes!(AboutDialog, on_dismiss, |_| (), true);
    escapes!(ShortcutsDialog, on_dismiss, |_| (), true);
    escapes!(AddressTxDialog, on_dismiss, |_| (), true);
    escapes!(TxDialog, on_dismiss, |_| (), true);
    escapes!(ExplorerDialog, on_dismiss, |_| (), true);
    escapes!(WalletInfoDialog, on_dismiss, |_| (), true);
    escapes!(CertDialog, on_dismiss, |_| (), true);
    escapes!(CertsDialog, on_dismiss, |_| (), true);
    escapes!(AlertsDialog, on_dismiss, |_| (), true);
    escapes!(CoinPickerDialog, on_cancel, |_| (), true);
    escapes!(BumpDialog, on_cancel, |_| (), true);
    escapes!(CosignDialog, on_cancel, |_| (), true);
    escapes!(TxFileDialog, on_dismiss, |_| (), true);
    escapes!(SettingsDialog, on_cancel, |_| (), true);
    escapes!(MessageDialog, on_dismiss, |_| (), true);
    escapes!(SigningTestDialog, on_dismiss, |_| (), true);
    escapes!(TestBackupDialog, on_dismiss, |_| (), true);
    escapes!(ImportKeysDialog, on_dismiss, |_| (), true);
    escapes!(WatchDialog, on_dismiss, |_| (), true);
    escapes!(CertViewDialog, on_dismiss, |_| (), true);
    escapes!(NewWalletDialog, on_dismiss, |_| (), true);
    escapes!(LabelDialog, on_dismiss, |_| (), true);
    escapes!(CompartmentDialog, on_dismiss, |_| (), true);
    escapes!(AssignDialog, on_dismiss, |_| (), true);
    // A signed transaction, and what the wizard holds, are not dropped.
    escapes!(ReviewDialog, on_cancel, |_| (), true);
    escapes!(ReviewDialog, on_cancel, |w| w.set_signed(true), false);
    escapes!(WalletWizard, on_dismiss, |_| (), true);
    escapes!(WalletWizard, on_dismiss, |w| w.set_position(1), false);
}

#[test]
fn escape_closes_an_open_list_first() {
    i_slint_backend_testing::init_no_event_loop();
    let w = AlertsDialog::new().unwrap();
    w.set_wallets(names(&["All open wallets", "Savings"]));
    let closed = std::rc::Rc::new(std::cell::Cell::new(0));
    w.on_dismiss({
        let closed = closed.clone();
        move || closed.set(closed.get() + 1)
    });
    open(&w);
    let list = control(&w, AccessibleRole::Combobox, "Wallet");
    list.invoke_accessible_expand_action();
    press(&w, Key::Escape);
    assert_eq!(closed.get(), 0, "the list");
    press(&w, Key::Escape);
    assert_eq!(closed.get(), 1, "the window");
}

/// The field that had the keyboard goes with its page of Settings.
#[test]
fn escape_works_after_another_section_is_clicked() {
    i_slint_backend_testing::init_no_event_loop();
    let w = SettingsDialog::new().unwrap();
    w.set_page(4);
    let n = std::rc::Rc::new(std::cell::Cell::new(0));
    w.on_cancel({
        let n = n.clone();
        move || n.set(n.get() + 1)
    });
    open(&w);
    let click = |role, label: &str| {
        let e = control(&w, role, label);
        let (at, size) = (e.absolute_position(), e.size());
        let position =
            slint::LogicalPosition::new(at.x + size.width / 2.0, at.y + size.height / 2.0);
        let button = slint::platform::PointerEventButton::Left;
        w.window()
            .dispatch_event(WindowEvent::PointerPressed { position, button });
        w.window()
            .dispatch_event(WindowEvent::PointerReleased { position, button });
    };
    click(AccessibleRole::TextInput, "SOCKS5 proxy (Tor)");
    press(&w, "x");
    assert_eq!(w.get_tor_proxy(), "x", "the field has the keyboard");
    click(AccessibleRole::Tab, "General");
    assert_eq!(w.get_page(), 0);
    press(&w, Key::Escape);
    assert_eq!(n.get(), 1);
}

#[test]
fn escape_works_after_the_pressed_button_is_gone() {
    i_slint_backend_testing::init_no_event_loop();
    let w = ReviewDialog::new().unwrap();
    w.set_can_sign(true);
    let done = std::rc::Rc::new(std::cell::Cell::new((0, 0)));
    w.on_sign({
        let done = done.clone();
        move || done.set((done.get().0 + 1, done.get().1))
    });
    w.on_cancel({
        let done = done.clone();
        move || done.set((done.get().0, done.get().1 + 1))
    });
    open(&w);
    for _ in 0..20 {
        press(&w, Key::Tab);
        press(&w, Key::Space);
        if done.get().0 == 1 {
            break;
        }
    }
    let before = done.get();
    assert_eq!(before.0, 1);
    w.set_signed(true);
    w.set_unsure(true);
    i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(1));
    press(&w, Key::Escape);
    assert_eq!(done.get().1, before.1 + 1);
}

#[test]
fn shortcuts_are_read_row_by_row() {
    i_slint_backend_testing::init_no_event_loop();
    let w = ShortcutsDialog::new().unwrap();
    open(&w);
    let mut rows = ElementQuery::from_root(&w)
        .match_descendants()
        .match_accessible_role(AccessibleRole::ListItem)
        .find_all();
    // One row stands for several elements.
    rows.sort_by_key(|r| r.accessible_item_index());
    rows.dedup_by_key(|r| r.accessible_item_index());
    assert_eq!(rows.len(), 14);
    for r in &rows {
        // Words only: a screen reader may leave symbols out.
        let label = r.accessible_label().unwrap();
        assert!(label.is_ascii() && !label.contains('+'), "{label}");
    }
    assert_eq!(
        rows[2].accessible_label().unwrap(),
        "Everywhere: Escape. Close the window (the main one stays open)."
    );
    // The keyboard is on the first row at once, and the arrows move it.
    let on = || {
        rows.iter()
            .position(|r| r.accessible_item_selected() == Some(true))
    };
    assert_eq!(on(), Some(0));
    press(&w, Key::DownArrow);
    assert_eq!(on(), Some(1));
    press(&w, Key::End);
    assert_eq!(on(), Some(13));
}

/// A window whose content has a limit below the size it asks for opens as
/// narrow as it can get, and cannot be made wider.
#[test]
fn windows_can_be_widened() {
    use slint::private_unstable_api::re_exports::{ItemTreeRc, Orientation, WindowInner};
    i_slint_backend_testing::init_no_event_loop();
    macro_rules! widens {
        ($($t:ident)*) => {$({
            let w = $t::new().unwrap();
            let c = WindowInner::from_pub(w.window()).component();
            let info = ItemTreeRc::borrow_pin(&c)
                .as_ref()
                .layout_info(Orientation::Horizontal);
            assert!(info.max > 10_000.0, "{}: {}", stringify!($t), info.max);
        })*};
    }
    widens!(ExplorerDialog TxDialog ReviewDialog);
}
