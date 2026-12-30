//! What `input` makes of macOS's answers: the programs that listen, by
//! name, and a flood of messages told from work. Apart, so that its tests
//! run on every system.

use crate::{Listener, Listeners};

/// A bit of `CGEventMask` for each of these `CGEventType`s.
const fn mask(types: &[u32]) -> u64 {
    let (mut m, mut i) = (0, 0);
    while i < types.len() {
        m |= 1 << types[i];
        i += 1;
    }
    m
}

/// Key down, up, and the modifiers.
const KEYS: u64 = mask(&[10, 11, 12]);
/// Buttons, moves, drags and the wheel.
const MOUSE: u64 = mask(&[1, 2, 3, 4, 5, 6, 7, 22, 25, 26, 27]);

/// One entry per program, however many processes and taps it has; those of
/// macOS last.
pub fn sorted(found: impl Iterator<Item = (i32, Option<Program>, u64)>) -> Listeners {
    let mut out = Listeners::default();
    let mut nameless = Vec::new();
    for (pid, program, events) in found {
        let (keys, mouse) = (events & KEYS != 0, events & MOUSE != 0);
        let Some(p) = program else {
            if !nameless.contains(&pid) {
                nameless.push(pid);
            }
            continue;
        };
        match out
            .named
            .iter_mut()
            .find(|l| l.name == p.name && l.system == p.system)
        {
            Some(l) => {
                l.keys |= keys;
                l.mouse |= mouse;
            }
            None => out.named.push(Listener {
                name: p.name,
                system: p.system,
                keys,
                mouse,
            }),
        }
    }
    out.named.sort_by_key(|l| (l.system, l.name.to_lowercase()));
    out.nameless = nameless.len();
    out
}

#[derive(Debug, PartialEq)]
pub struct Program {
    pub name: String,
    /// Where only macOS itself puts programs.
    pub system: bool,
}

/// The program at `path`: the outermost app it is in, or the file.
pub fn named(path: &str) -> Option<Program> {
    let app = path.split('/').find_map(|part| part.strip_suffix(".app"));
    let name = shown(app.or_else(|| path.rsplit('/').next())?)?;
    // The rest of /usr is as protected as /System; /usr/local is not.
    let system = path.starts_with("/System/")
        || path.starts_with("/usr/") && !path.starts_with("/usr/local/")
        || path.starts_with("/sbin/")
        || path.starts_with("/bin/");
    Some(Program { name, system })
}

/// A name fit to show: the program chose it. Nothing that breaks a line or
/// turns the direction of the text after it.
pub fn shown(name: &str) -> Option<String> {
    let odd = |c: char| {
        c.is_control()
            || matches!(c, '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}')
    };
    let name: String = name.chars().filter(|c| !odd(*c)).take(48).collect();
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_string())
}

/// Messages a second to the rest of the system that no work of Gallium's
/// needs. Measured: the signer in use sends up to 600, the loop that froze
/// a Mac 25 000 and more (`docs/CODE.md` C28).
const FLOOD: f64 = 10_000.0;
/// So many seconds in a row.
const SECONDS: u32 = 3;

/// Tells a flood from a moment of much work.
#[derive(Default)]
pub struct Flood {
    last: Option<i32>,
    seconds: u32,
}

impl Flood {
    /// `sent`: the system's count, which goes round; `after`: seconds since
    /// the last call. Whether it is a flood by now.
    pub fn is(&mut self, sent: i32, after: f64) -> bool {
        if let Some(last) = self.last.replace(sent) {
            let new = f64::from(sent.wrapping_sub(last) as u32);
            if new / after.max(0.1) > FLOOD {
                self.seconds += 1;
            } else {
                self.seconds = 0;
            }
        }
        self.seconds >= SECONDS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_by_name() {
        let p = |name: &str, system| {
            Some(Program {
                name: name.into(),
                system,
            })
        };
        assert_eq!(
            named("/Applications/A b.app/Contents/MacOS/x"),
            p("A b", false)
        );
        assert_eq!(
            named("/Applications/A.app/Contents/Helpers/B.app/Contents/MacOS/b"),
            p("A", false)
        );
        assert_eq!(
            named("/usr/sbin/universalaccessd"),
            p("universalaccessd", true)
        );
        assert_eq!(named("/usr/local/bin/tool"), p("tool", false));
        assert_eq!(named("/Users/x/System/tool"), p("tool", false));
        // Nothing the program chose breaks the list.
        assert_eq!(named("/a/b\n\u{202E}c"), p("bc", false));
        assert_eq!(named("/a/\u{200B}\n"), None);
        assert_eq!(named(""), None);
        assert_eq!(named(&"é".repeat(500)).unwrap().name.chars().count(), 48);
    }

    #[test]
    fn one_entry_per_program() {
        let p = |name: &str, system| {
            Some(Program {
                name: name.into(),
                system,
            })
        };
        let l = sorted(
            [
                (1, p("part", true), 1 << 10),
                (2, p("Zoo", false), 1 << 5),
                (3, None, 0),
                (3, None, 1 << 10),
                (2, p("Zoo", false), 1 << 11),
                (4, None, 0),
                (5, p("bar", false), 1 << 14),
            ]
            .into_iter(),
        );
        let names: Vec<&str> = l.named.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, ["bar", "Zoo", "part"]);
        assert!(l.named[1].keys && l.named[1].mouse);
        assert!(!l.named[0].keys && !l.named[0].mouse);
        assert_eq!(l.nameless, 2);
    }

    #[test]
    fn a_flood_and_a_busy_moment() {
        let mut f = Flood::default();
        // The first count says nothing; two busy seconds are not enough.
        for (n, flood) in [
            (2_000_000, false),
            (2_030_000, false),
            (2_060_000, false),
            (2_060_500, false),
            (2_090_500, false),
            (2_120_500, false),
            (2_150_500, true),
        ] {
            assert_eq!(f.is(n, 1.0), flood, "{n}");
        }
        // The count goes round; a late look is not a flood.
        let mut f = Flood::default();
        assert!(!f.is(i32::MAX - 10, 1.0));
        for i in 0..5 {
            assert!(!f.is(i32::MIN + 100 + i * 500, 1.0));
        }
        let mut f = Flood::default();
        for i in 0..5 {
            assert!(!f.is(i * 60_000, 60.0));
        }
    }
}
