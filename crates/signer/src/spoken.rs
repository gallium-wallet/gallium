//! What a screen reader says when a page appears on the device: everything
//! on it that the user has to know to answer. The page's number and which
//! keys answer it are added in `signer.slint` (`Screen`).

use slint::{Model, ModelRc, SharedString, VecModel};

use crate::Page;
use crate::device::{ADDRESS, AMOUNT, CAMERA, CHOICE, ENTROPY, RESULT};
use crate::seed_entry::ENTRY as SEED_ENTRY;

/// The pages for the screen, each with its words for a screen reader.
pub fn pages(pages: Vec<Page>) -> ModelRc<Page> {
    ModelRc::new(VecModel::from(
        pages.into_iter().map(page).collect::<Vec<_>>(),
    ))
}

/// One page with its words, for a page replaced while it is shown.
pub fn page(p: Page) -> Page {
    Page {
        spoken: spoken(&p),
        ..p
    }
}

fn spoken(p: &Page) -> SharedString {
    let result = match (p.kind == RESULT, p.big.as_str()) {
        (true, "✓") => Some("Done"),
        (true, "✕") => Some("Not done"),
        _ => None,
    };
    let mut parts: Vec<String> = Vec::new();
    // "DONE" stands above every result, good or bad.
    if result.is_none() {
        parts.push(p.title.to_string());
    }
    match p.kind {
        // Pages sent again as they change: what counts along is left out,
        // or every step would be read out.
        ENTROPY | CAMERA => {}
        _ => parts.push(result.unwrap_or(&p.big).to_string()),
    }
    parts.push(p.unit.to_string());
    if p.kind == ADDRESS {
        let groups: Vec<String> = p.groups.iter().map(|g| g.to_string()).collect();
        parts.push(groups.join(" "));
    }
    // While a word is typed only the question and what is wrong with it.
    if p.kind != SEED_ENTRY {
        parts.push(p.body.to_string());
    }
    if p.kind == CHOICE {
        parts.push(match p.choices.row_count() {
            1 => "1 choice".into(),
            n => format!("{n} choices"),
        });
    }
    // "0.10 000 000" and "BTC" belong together.
    let amount = p.kind == AMOUNT;
    let mut out = String::new();
    for (i, part) in parts.iter().enumerate() {
        let part = part.replace('✓', "Enter").replace('✕', "Escape");
        let part = part.split_whitespace().collect::<Vec<_>>().join(" ");
        if part.is_empty() {
            continue;
        }
        if !out.is_empty() {
            let joined = (amount && i == 2) || out.ends_with(['.', '?', '!', ':']);
            out.push_str(if joined { " " } else { ". " });
        }
        out.push_str(&part);
    }
    out.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(v: &[&str]) -> ModelRc<SharedString> {
        ModelRc::new(VecModel::from(
            v.iter().map(|s| SharedString::from(*s)).collect::<Vec<_>>(),
        ))
    }

    #[test]
    fn says_what_is_on_the_page() {
        let say = |p: Page| spoken(&p).to_string();
        assert_eq!(
            say(Page {
                kind: AMOUNT,
                title: "SEND".into(),
                big: "0.10 000 000".into(),
                unit: "BTC".into(),
                body: "fee\n0.00 001 000".into(),
                ..Default::default()
            }),
            "SEND. 0.10 000 000 BTC. fee 0.00 001 000"
        );
        assert_eq!(
            say(Page {
                kind: ADDRESS,
                title: "TO".into(),
                groups: strings(&["bc1q", "w508", "d6"]),
                body: "checked".into(),
                ..Default::default()
            }),
            "TO. bc1q w508 d6. checked"
        );
        assert_eq!(
            say(Page {
                kind: 3,
                title: "WORD 1".into(),
                big: "abandon".into(),
                body: "Write it down.".into(),
                ..Default::default()
            }),
            "WORD 1. abandon. Write it down."
        );
        assert_eq!(
            say(Page {
                kind: 4,
                title: "SIGN?".into(),
                big: "Hold ✓".into(),
                ..Default::default()
            }),
            "SIGN? Hold Enter"
        );
        let result = |big: &str| Page {
            kind: RESULT,
            title: "DONE".into(),
            big: big.into(),
            body: "Rejected".into(),
            ..Default::default()
        };
        assert_eq!(say(result("✓")), "Done. Rejected");
        assert_eq!(say(result("✕")), "Not done. Rejected");
    }

    /// A page replaced while it is shown (the camera's) keeps its words.
    #[test]
    fn a_page_replaced_is_said_too() {
        let p = page(Page {
            kind: CAMERA,
            title: "SCAN".into(),
            big: "1 of 5".into(),
            body: "Hold it.".into(),
            ..Default::default()
        });
        assert_eq!(p.spoken, "SCAN. Hold it.");
        assert_eq!(pages(vec![p.clone()]).row_data(0).unwrap().spoken, p.spoken);
    }

    /// Pages sent again on every key, move or camera picture say the same,
    /// so they are not read out again.
    #[test]
    fn what_changes_by_itself_is_not_said() {
        for (kind, a, b) in [
            (ENTROPY, ("10%", "", "Type."), ("20%", "", "Type.")),
            (
                CAMERA,
                ("1 of 5", "", "Hold it."),
                ("2 of 5", "", "Hold it."),
            ),
        ] {
            let page = |(big, unit, body): (&str, &str, &str)| Page {
                kind,
                big: big.into(),
                unit: unit.into(),
                body: body.into(),
                ..Default::default()
            };
            assert_eq!(spoken(&page(a)), spoken(&page(b)));
        }
        let entry = |groups: &[&str]| Page {
            kind: SEED_ENTRY,
            big: "Word 3 of 12".into(),
            groups: strings(groups),
            body: "Type it".into(),
            ..Default::default()
        };
        assert_eq!(spoken(&entry(&["able", "about"])), spoken(&entry(&[])));
        assert_eq!(spoken(&entry(&[])), "Word 3 of 12");
    }
}
