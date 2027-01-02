//! Address intelligence: the lists of known addresses in the
//! `intelligence` folder, and what the user chose for each. Lookups stay on
//! this computer; the lists are read by `gallium-intel`.

use super::{App, vm};
use crate::settings::{ListChoice, Settings};
use crate::{AddrMark, IntelRow, SettingsDialog, fmt};
use gallium_core::wallet::{Flow, FlowItem};
use gallium_intel::{Bad, Entry, List};
use slint::{ComponentHandle, Model, SharedString};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::rc::{Rc, Weak};

/// The colours a list can have, as `Theme.mark` numbers them from 1.
/// Green is the wallet's own addresses.
const COLORS: [&str; 7] = ["red", "orange", "yellow", "blue", "purple", "pink", "grey"];
const GREY: usize = 6;
/// Warnings shown of one transaction.
const MAX_WARNINGS: usize = 5;
/// Lines on an address's card: every card of a transaction gets as tall.
const MAX_MARKS: usize = 5;
/// Addresses remembered, so that drawing them again reads no file.
const MAX_KNOWN: usize = 20_000;

/// The lists that are on. A window keeps those it was opened with.
#[derive(Default)]
pub(super) struct Intel {
    lists: Vec<Active>,
    /// Files there that cannot be used.
    bad: Vec<Bad>,
    known: RefCell<HashMap<String, Rc<[Hit]>>>,
}

struct Active {
    list: List,
    choice: ListChoice,
}

/// An address found on a list, by its place in `Intel::lists`.
struct Hit {
    list: usize,
    /// Or why the list could not be asked.
    entry: Result<Entry, String>,
}

/// `<config dir>/Gallium/intelligence`.
fn folder() -> Option<PathBuf> {
    Some(crate::settings::path()?.with_file_name("intelligence"))
}

fn color(name: &str) -> usize {
    COLORS.iter().position(|c| *c == name).unwrap_or(GREY)
}

impl Intel {
    /// The lists in `dir`, as `choices` has them; one not in there is on, as
    /// it suggests itself.
    pub(super) fn load(dir: &Path, choices: &[ListChoice]) -> Intel {
        let (lists, bad) = gallium_intel::scan(dir);
        let lists = lists
            .into_iter()
            .map(|list| {
                let choice = choices
                    .iter()
                    .find(|c| c.file == list.file)
                    .cloned()
                    .unwrap_or_else(|| ListChoice {
                        file: list.file.clone(),
                        on: true,
                        color: COLORS[color(&list.color)].into(),
                        warn: list.warn,
                    });
                Active { list, choice }
            })
            .collect();
        Intel {
            lists,
            bad,
            known: RefCell::default(),
        }
    }

    fn hits(&self, address: &str) -> Rc<[Hit]> {
        if let Some(h) = self.known.borrow().get(address) {
            return h.clone();
        }
        let mut found: Vec<Hit> = self
            .lists
            .iter()
            .enumerate()
            .filter(|(_, a)| a.choice.on)
            .filter_map(|(list, a)| {
                let entry = a.list.find(address).transpose()?;
                Some(Hit { list, entry })
            })
            .collect();
        // Those that warn first: the first one gives the colour.
        found.sort_by_key(|h| !self.lists[h.list].choice.warn);
        let found: Rc<[Hit]> = found.into();
        let mut known = self.known.borrow_mut();
        if known.len() >= MAX_KNOWN {
            known.clear();
        }
        known.insert(address.to_string(), found.clone());
        found
    }

    /// The lines for the address's card, those that warn first.
    pub(super) fn marks(&self, address: Option<&str>) -> Vec<AddrMark> {
        let hits = self.hits(address.unwrap_or_default());
        let mut marks: Vec<AddrMark> = hits
            .iter()
            .filter_map(|h| {
                let (a, e) = (&self.lists[h.list], h.entry.as_ref().ok()?);
                let warn = if a.choice.warn { "⚠ " } else { "" };
                let text = if e.name.is_empty() {
                    format!("{warn}{}", a.list.title)
                } else {
                    format!("{warn}{}: {}", a.list.title, e.name)
                };
                Some(AddrMark {
                    text: text.into(),
                    tint: color(&a.choice.color) as i32 + 1,
                })
            })
            .collect();
        if marks.len() > MAX_MARKS {
            let more = marks.len() - (MAX_MARKS - 1);
            marks.truncate(MAX_MARKS - 1);
            marks.push(AddrMark {
                text: format!("On {more} more lists").into(),
                tint: GREY as i32 + 1,
            });
        }
        marks
    }

    /// What the lists that warn say of a transaction, and those that could
    /// not be asked. Nothing is ever held back for it.
    pub(super) fn warnings(&self, flow: &Flow) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut failed: Vec<String> = Vec::new();
        fn of(items: &[FlowItem]) -> impl Iterator<Item = &str> {
            items.iter().filter_map(|i| i.address.as_deref())
        }
        let from: BTreeSet<&str> = of(&flow.inputs).collect();
        // What goes back to where it came from is said once.
        let to: BTreeSet<&str> = of(&flow.outputs).filter(|a| !from.contains(a)).collect();
        for (addresses, what) in [(to, "Pays to"), (from, "Spends from")] {
            for address in addresses {
                for h in self.hits(address).iter() {
                    let a = &self.lists[h.list];
                    if !a.choice.warn {
                        continue;
                    }
                    let (to, text) = match &h.entry {
                        Ok(e) => {
                            let mut text = format!(
                                "{what} {}, which is on your list “{}”",
                                fmt::short(address),
                                a.list.title
                            );
                            if !e.name.is_empty() {
                                text += &format!(": {}", e.name);
                            }
                            (&mut out, text + ".")
                        }
                        Err(_) => (
                            &mut failed,
                            format!(
                                "Not checked against your list “{}”: it cannot be read.",
                                a.list.title
                            ),
                        ),
                    };
                    if !to.contains(&text) {
                        to.push(text);
                    }
                }
            }
        }
        if out.len() > MAX_WARNINGS {
            let more = out.len() - MAX_WARNINGS;
            out.truncate(MAX_WARNINGS);
            out.push(format!("And {more} more addresses on your lists."));
        }
        out.extend(failed);
        out
    }

    fn rows(&self) -> Vec<IntelRow> {
        let used = self.lists.iter().map(|a| {
            let (l, c) = (&a.list, &a.choice);
            let count = match l.count() {
                Ok(1) => "1 address".into(),
                Ok(n) => format!("{} addresses", fmt::count(n)),
                Err(e) => e,
            };
            let mut detail = format!("{count} · {}", l.file);
            if !l.made.is_empty() {
                detail += &format!(" · of {}", l.made);
            }
            if !l.about.is_empty() {
                detail = format!("{}\n{detail}", l.about);
            }
            IntelRow {
                file: l.file.as_str().into(),
                title: l.title.as_str().into(),
                detail: detail.into(),
                on: c.on,
                color: color(&c.color) as i32,
                warn: c.warn,
                bad: false,
            }
        });
        let bad = self.bad.iter().map(|b| IntelRow {
            file: b.file.as_str().into(),
            title: b.file.as_str().into(),
            detail: format!("Not used. {}.", b.why).into(),
            bad: true,
            ..Default::default()
        });
        used.chain(bad).collect()
    }
}

/// The choices in the window, and `before`'s of lists that are not there now.
pub(super) fn choices(d: &SettingsDialog, before: &[ListChoice]) -> Vec<ListChoice> {
    let mut now: Vec<ListChoice> = d
        .get_lists()
        .iter()
        .filter(|r| !r.bad)
        .map(|r| ListChoice {
            file: r.file.to_string(),
            on: r.on,
            color: COLORS[(r.color.max(0) as usize).min(GREY)].into(),
            warn: r.warn,
        })
        .collect();
    for b in before {
        if !now.iter().any(|c| c.file == b.file) {
            now.push(b.clone());
        }
    }
    now
}

impl App {
    /// The lists as the settings have them.
    pub(super) fn load_intel(&mut self) {
        if let Some(dir) = folder() {
            self.intel = Rc::new(Intel::load(&dir, &self.settings.lists));
        }
    }

    /// Settings → Address intelligence.
    pub(super) fn fill_intel(&self, d: &SettingsDialog) {
        if let Some(dir) = folder() {
            // For the user to find. Without it there are just no lists.
            let _ = std::fs::create_dir_all(&dir);
            d.set_lists_folder(dir.display().to_string().into());
        }
        d.set_lists(vm(self.intel.rows()));
        d.on_list_changed({
            let weak = d.as_weak();
            move |i, on, color, warn| {
                let Some(d) = weak.upgrade() else { return };
                let rows = d.get_lists();
                if let Some(mut r) = rows.row_data(i as usize) {
                    (r.on, r.color, r.warn) = (on, color, warn);
                    rows.set_row_data(i as usize, r);
                }
            }
        });
        d.on_look_again(with_app!(self.me, |a| a.look_for_lists()));
        d.on_copy(with_app!(self.me, |a, text: SharedString| {
            a.copy(text.as_str());
            if let Some(d) = &a.settings_dialog {
                d.set_ok(true);
                d.set_message("Copied.".into());
            }
        }));
    }

    /// Files were put there or taken away while Settings is open. What is
    /// chosen in it stays.
    fn look_for_lists(&mut self) {
        let (Some(d), Some(dir)) = (&self.settings_dialog, folder()) else {
            return;
        };
        let now = choices(d, &self.settings.lists);
        // Used from now on, as chosen before; the choices when saved.
        self.intel = Rc::new(Intel::load(&dir, &self.settings.lists));
        let rows = Intel::load(&dir, &now).rows();
        d.set_ok(true);
        d.set_message(
            match rows.iter().filter(|r| !r.bad).count() {
                0 => "No lists there.".into(),
                1 => "1 list there.".into(),
                n => format!("{n} lists there."),
            }
            .into(),
        );
        d.set_lists(vm(rows));
    }

    /// Settings saved: whether the lists are used otherwise than `before`.
    pub(super) fn intel_saved(&mut self, before: &Settings) {
        if before.lists != self.settings.lists {
            self.load_intel();
        }
    }
}

/// Pretend lists for the tests and pictures.
#[cfg(any(test, feature = "screenshot"))]
impl App {
    #[cfg(test)]
    pub(super) fn use_lists(&mut self, dir: &Path, choices: &[ListChoice]) {
        self.intel = Rc::new(Intel::load(dir, choices));
    }

    #[cfg(feature = "screenshot")]
    pub(super) fn shot_lists(&self) {
        let Some(d) = &self.settings_dialog else {
            return;
        };
        let row = |title: &str, detail: &str, color: i32, warn: bool| IntelRow {
            file: "x.db".into(),
            title: title.into(),
            detail: detail.into(),
            on: true,
            color,
            warn,
            bad: false,
        };
        d.set_lists_folder("~/Library/Application Support/Gallium/intelligence".into());
        d.set_lists(vm(vec![
            row(
                "US sanctions (OFAC)",
                "Addresses on the SDN list of the US Treasury's Office of Foreign Assets Control.\n534 addresses · restricted-us.db · of 2027-01-02",
                0,
                true,
            ),
            row(
                "Exchanges",
                "Addresses exchanges published or were found to use.\n337,775 addresses · exchanges.db · of 2027-01-02",
                3,
                false,
            ),
            IntelRow {
                file: "notes.db".into(),
                title: "notes.db".into(),
                detail: "Not used. Not in the format of Gallium's lists (see INTELLIGENCE.md).".into(),
                bad: true,
                ..Default::default()
            },
        ]));
    }
}
