//! Typing seed words in on the signer, made hard to log.
//!
//! - The words are asked in a random order ("Word 7 of 12"): what a
//!   keylogger records is the words, but not where they go.
//! - Decoy words from the same word list are mixed in ("Type: brain");
//!   a recording without the screen cannot tell them from real ones.
//! - Every word can be clicked in on the signer's own keyboard (no OS
//!   keystrokes at all), whose layout can be shuffled; completions from
//!   the word list can be clicked too.
//!
//! Used by the device's "enter seed" request and the preview.

use bip39::Language;
use slint::{ModelRc, SharedString, VecModel};

use crate::{Page, page};
use bitcoin::secp256k1::rand::Rng;
use bitcoin::secp256k1::rand::seq::SliceRandom;

/// The seed word entry page kind (see `Page` in signer.slint).
pub const ENTRY: i32 = 8;

/// Completions shown at most.
const SUGGESTIONS: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Prompt {
    /// The real word at this position (0-based).
    Word(usize),
    /// A decoy: this word must be typed, and is thrown away.
    Decoy(&'static str),
}

pub struct SeedEntry {
    /// The word list: BIP39 English, or SLIP-39's.
    list: &'static [&'static str],
    /// Title of the entry screens.
    label: &'static str,
    count: usize,
    prompts: Vec<Prompt>,
    at: usize,
    words: Vec<Option<&'static str>>,
    /// A quiz on a new seed's words: what each position must be.
    expected: Option<Vec<&'static str>>,
}

fn list() -> &'static [&'static str] {
    Language::English.word_list()
}

/// BIP39's English words and Electrum's old ones, sorted, each once.
fn electrum_list() -> &'static [&'static str] {
    static L: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    L.get_or_init(|| {
        let mut v: Vec<&'static str> = list()
            .iter()
            .chain(gallium_core::electrum::old_words())
            .copied()
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    })
}

/// Word-list words starting with `prefix` (none for an empty prefix).
#[cfg(test)]
pub fn suggestions(prefix: &str) -> Vec<&'static str> {
    suggestions_in(list(), prefix)
}

fn suggestions_in(list: &'static [&'static str], prefix: &str) -> Vec<&'static str> {
    let prefix = prefix.trim().to_lowercase();
    if prefix.is_empty() {
        return Vec::new();
    }
    list.iter()
        .filter(|w| w.starts_with(&prefix))
        .take(SUGGESTIONS)
        .copied()
        .collect()
}

/// The word meant by `typed`: an exact word, or a prefix only one word
/// has (every word is unique by its first four letters).
pub fn resolve(typed: &str) -> Option<&'static str> {
    resolve_in(list(), typed)
}

fn resolve_in(list: &'static [&'static str], typed: &str) -> Option<&'static str> {
    let t = typed.trim().to_lowercase();
    if t.is_empty() {
        return None;
    }
    if let Some(w) = list.iter().find(|w| **w == t) {
        return Some(w);
    }
    let mut m = list.iter().filter(|w| w.starts_with(&t));
    match (m.next(), m.next()) {
        (Some(w), None) => Some(w),
        _ => None,
    }
}

impl SeedEntry {
    /// `count` real words in a random order, with a third to a half as
    /// many decoys at random places.
    pub fn new(count: usize) -> SeedEntry {
        SeedEntry::new_in(count, list(), "ENTER SEED")
    }

    /// The same for a SLIP-39 share (its own word list).
    pub fn share(count: usize, n: usize) -> SeedEntry {
        let label = match n {
            1 => "ENTER SHARE 1",
            2 => "ENTER SHARE 2",
            3 => "ENTER SHARE 3",
            4 => "ENTER SHARE 4",
            _ => "ENTER SHARE",
        };
        SeedEntry::new_in(count, crate::slip39::words(), label)
    }

    /// The same for an Electrum seed: words of BIP39's list (2.x seeds)
    /// or of Electrum's old one (1.x).
    pub fn electrum(count: usize) -> SeedEntry {
        SeedEntry::new_in(count, electrum_list(), "ENTER ELECTRUM SEED")
    }

    fn new_in(count: usize, list: &'static [&'static str], label: &'static str) -> SeedEntry {
        let mut rng = bitcoin::secp256k1::rand::thread_rng();
        let mut prompts: Vec<Prompt> = (0..count).map(Prompt::Word).collect();
        prompts.shuffle(&mut rng);
        let decoys = rng.gen_range(count / 3..=count / 2);
        for _ in 0..decoys {
            let w = list[rng.gen_range(0..list.len())];
            let at = rng.gen_range(0..=prompts.len());
            prompts.insert(at, Prompt::Decoy(w));
        }
        SeedEntry {
            list,
            label,
            count,
            prompts,
            at: 0,
            words: vec![None; count],
            expected: None,
        }
    }

    /// Asks `asks` of a new seed's `words` back, in a random order and
    /// without decoys: were they written down correctly?
    pub fn quiz(words: &[&str], asks: usize) -> Option<SeedEntry> {
        let expected: Vec<&'static str> =
            words.iter().map(|w| resolve(w)).collect::<Option<_>>()?;
        let mut rng = bitcoin::secp256k1::rand::thread_rng();
        let mut positions: Vec<usize> = (0..expected.len()).collect();
        positions.shuffle(&mut rng);
        positions.truncate(asks.min(expected.len()));
        Some(SeedEntry {
            list: list(),
            label: "CHECK BACKUP",
            count: expected.len(),
            prompts: positions.into_iter().map(Prompt::Word).collect(),
            at: 0,
            words: vec![None; expected.len()],
            expected: Some(expected),
        })
    }

    pub fn is_quiz(&self) -> bool {
        self.expected.is_some()
    }

    pub fn count(&self) -> usize {
        self.count
    }

    pub fn current(&self) -> Option<&Prompt> {
        self.prompts.get(self.at)
    }

    /// Real words entered so far.
    pub fn entered(&self) -> usize {
        self.words.iter().filter(|w| w.is_some()).count()
    }

    /// Takes what was typed for the current prompt; an error says why not.
    pub fn enter(&mut self, typed: &str) -> Result<(), &'static str> {
        let Some(p) = self.current().cloned() else {
            return Err("all words are in");
        };
        let w = resolve_in(self.list, typed).ok_or("not a word of the list")?;
        match p {
            Prompt::Decoy(d) if d != w => return Err("type the word shown"),
            Prompt::Decoy(_) => {}
            Prompt::Word(i) => {
                if let Some(e) = &self.expected
                    && e[i] != w
                {
                    return Err("not what was shown: check your paper");
                }
                self.words[i] = Some(w)
            }
        }
        self.at += 1;
        Ok(())
    }

    /// The screen for the current prompt, with completions of `typed` and
    /// an error if any; None once every prompt is answered.
    pub fn page(&self, typed: &str, error: &str) -> Option<Page> {
        let p = match self.current()? {
            Prompt::Word(i) if self.is_quiz() => Page {
                big: format!("Word {} of {}", i + 1, self.count).into(),
                body: format!(
                    "from your paper · {} of {} checked",
                    self.at,
                    self.prompts.len()
                )
                .into(),
                ..page(ENTRY, "CHECK BACKUP")
            },
            Prompt::Word(i) => Page {
                big: format!("Word {} of {}", i + 1, self.count).into(),
                body: format!(
                    "type it or pick below · {} of {} in",
                    self.entered(),
                    self.count
                )
                .into(),
                ..page(ENTRY, self.label)
            },
            Prompt::Decoy(w) => Page {
                big: format!("Type: {w}").into(),
                body: "a decoy for keyloggers: type it as shown, it is not kept".into(),
                tone: 2,
                ..page(ENTRY, self.label)
            },
        };
        Some(Page {
            groups: ModelRc::new(VecModel::from(
                suggestions_in(self.list, typed)
                    .into_iter()
                    .map(SharedString::from)
                    .collect::<Vec<_>>(),
            )),
            unit: error.into(),
            ..p
        })
    }

    /// The words in order, once all are in (never for a quiz).
    pub fn words(&self) -> Option<Vec<&'static str>> {
        if self.is_quiz() {
            return None;
        }
        self.words.iter().copied().collect()
    }

    /// The phrase, once complete, if its checksum holds (never for a quiz).
    pub fn mnemonic(&self) -> Option<bip39::Mnemonic> {
        if self.is_quiz() || !std::ptr::eq(self.list, list()) {
            return None;
        }
        let words: Option<Vec<&str>> = self.words.iter().copied().collect();
        bip39::Mnemonic::parse_in(Language::English, words?.join(" ")).ok()
    }
}

/// The keyboard rows as the UI takes them.
pub fn layout_model(shuffled: bool) -> ModelRc<ModelRc<SharedString>> {
    let rows: Vec<ModelRc<SharedString>> = layout(shuffled)
        .into_iter()
        .map(|r| {
            ModelRc::new(VecModel::from(
                r.into_iter().map(SharedString::from).collect::<Vec<_>>(),
            ))
        })
        .collect();
    ModelRc::new(VecModel::from(rows))
}

/// Letters for the signer's keyboard: QWERTY, or shuffled.
pub fn layout(shuffled: bool) -> Vec<Vec<String>> {
    let mut letters: Vec<char> = "qwertyuiopasdfghjklzxcvbnm".chars().collect();
    if shuffled {
        letters.shuffle(&mut bitcoin::secp256k1::rand::thread_rng());
    }
    [10, 9, 7]
        .iter()
        .scan(0, |at, n| {
            let row = letters[*at..*at + n]
                .iter()
                .map(|c| c.to_string())
                .collect();
            *at += n;
            Some(row)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn words_in_any_order_with_decoys() {
        let words: Vec<&str> = WORDS.split(' ').collect();
        let mut e = SeedEntry::new(12);
        let mut decoys = 0;
        while let Some(p) = e.current().cloned() {
            match p {
                Prompt::Word(i) => e.enter(words[i]).unwrap(),
                Prompt::Decoy(d) => {
                    decoys += 1;
                    let other = if d == "zoo" { "zone" } else { "zoo" };
                    assert_eq!(e.enter(other), Err("type the word shown"));
                    e.enter(d).unwrap();
                }
            }
        }
        assert!((4..=6).contains(&decoys), "{decoys}");
        assert_eq!(e.entered(), 12);
        assert_eq!(e.mnemonic().unwrap().to_string(), WORDS);
    }

    #[test]
    fn quiz_checks_three_words() {
        let words: Vec<&str> = WORDS.split(' ').collect();
        let mut q = SeedEntry::quiz(&words, 3).unwrap();
        assert!(q.is_quiz());
        let mut asked = 0;
        while let Some(Prompt::Word(i)) = q.current().cloned() {
            let wrong = if words[i] == "about" { "zoo" } else { "about" };
            assert!(q.enter(wrong).is_err());
            q.enter(words[i]).unwrap();
            asked += 1;
        }
        assert_eq!(asked, 3);
        assert!(q.current().is_none() && q.mnemonic().is_none());
        assert!(SeedEntry::quiz(&["notaword"], 1).is_none());
    }

    #[test]
    fn electrum_words() {
        // An old seed's words, some not in BIP39's list.
        let old =
            "powerful random nobody notice nothing important anyway look away hidden message over";
        let words: Vec<&str> = old.split(' ').collect();
        let mut e = SeedEntry::electrum(12);
        while let Some(p) = e.current().cloned() {
            match p {
                Prompt::Word(i) => e.enter(words[i]).unwrap(),
                Prompt::Decoy(d) => e.enter(d).unwrap(),
            }
        }
        assert_eq!(e.words().unwrap().join(" "), old);
        assert!(e.mnemonic().is_none());
        assert!(words.iter().any(|w| !list().contains(w)));
    }

    #[test]
    fn completion() {
        assert_eq!(suggestions("aba"), vec!["abandon"]);
        assert_eq!(suggestions("ab").len(), 4);
        assert_eq!(resolve("aban"), Some("abandon"));
        assert_eq!(resolve("ABOUT"), Some("about"));
        assert_eq!(resolve("ab"), None);
        assert_eq!(resolve("bitcoinz"), None);
        let l = layout(true);
        assert_eq!(l.iter().map(Vec::len).collect::<Vec<_>>(), vec![10, 9, 7]);
        let mut all: Vec<String> = l.concat();
        all.sort();
        assert_eq!(all.concat(), "abcdefghijklmnopqrstuvwxyz");
    }
}
