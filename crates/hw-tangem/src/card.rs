//! What a card is, for the signer's diagnostics. Nothing here changes
//! anything on it: every command is a READ.

use std::str::FromStr;
use std::time::Duration;

use bitcoin::bip32::DerivationPath;
use gallium_hw::{Prompt, Ui};
use gallium_nfc::{Link, Reply};
use zeroize::Zeroizing;

use crate::data::{Backup, Card, Node, printable, setting};
use crate::session::{CodeKind, Error, Session};

/// The longest line shown.
const LINE: usize = 200;

/// How long a card may put off one command here, where nobody can cancel.
const PATIENCE: Duration = Duration::from_secs(60);

/// Paths tried by [`inspect`], from three steps to seven.
const PATHS: [&str; 12] = [
    "84'/0'/0'",
    "84'/0'/0",
    "84'/0'/0'/0",
    "48'/0'/0'/2'",
    "84'/0'/0'/0/0",
    "48'/0'/0'/2'/0",
    "48'/0'/0'/2'/0'",
    "84'/0'/0'/0/0/0",
    "48'/0'/0'/2'/0/0",
    "48'/0'/0'/2'/0'/0'",
    "84'/0'/0'/0/0/0/0",
    "48'/0'/0'/2'/0/0/0",
];

/// Nobody watching, and nobody to give up.
struct Quiet;

impl Ui for Quiet {
    fn prompt(&self, _: Prompt) {}

    fn cancelled(&self) -> bool {
        false
    }
}

struct Borrowed<'a>(&'a mut dyn Link);

impl Link for Borrowed<'_> {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Reply, gallium_nfc::Error> {
        self.0.transmit(apdu)
    }
}

fn select<'a>(link: Box<dyn Link + 'a>) -> Option<Session<'a>> {
    Session::select(link, &Quiet, Some(PATIENCE)).ok()?
}

/// Whether the card is Tangem's.
pub(crate) fn is_tangem(link: Box<dyn Link>) -> bool {
    select(link).is_some()
}

/// The last check of everything shown: plain ASCII, not too long.
fn line(s: String) -> String {
    printable(&s, LINE)
}

fn set(is: bool) -> &'static str {
    if is { "set" } else { "not set" }
}

fn summary(c: &Card) -> String {
    let id: String = c.id.iter().map(|b| format!("{b:02X}")).collect();
    let issuer = c.issuer.as_deref().unwrap_or("not named");
    // It answered without one: an older card would not, with one set.
    let access_code = c.access_code_set.unwrap_or(false);
    line(format!(
        "Tangem card {id}, firmware {}, issuer {issuer}, room for {} wallet{}, access code {}",
        c.firmware.text,
        c.room,
        if c.room == 1 { "" } else { "s" },
        set(access_code)
    ))
}

const LOCKED: &str = "Tangem card; an access code is set, and it says nothing without it";

fn unreadable(e: &Error) -> String {
    line(format!("Tangem card; reading it failed: {e}"))
}

/// One line naming the card on the link; `None`: not a Tangem card.
pub fn identify(link: &mut dyn Link) -> Option<String> {
    let mut s = select(Box::new(Borrowed(link)))?;
    Some(match s.read_card() {
        Ok(c) => summary(c),
        Err(Error::AccessCode) => LOCKED.into(),
        Err(e) => unreadable(&e),
    })
}

fn settings(c: &Card) -> Vec<String> {
    let yes = |bit| if c.has(bit) { "yes" } else { "no" };
    let mut encryption = vec!["strong"];
    if c.has(setting::FAST_ENCRYPTION) {
        encryption.push("fast");
    }
    if c.has(setting::UNENCRYPTED) {
        encryption.push("none");
    }
    let backup = match c.backup {
        Some((Backup::Active, n)) => format!("active, with {n} other cards"),
        Some((Backup::Linked, n)) => format!("not finished, {n} other cards linked"),
        Some((Backup::None, _)) => "none".into(),
        None => "it does not say".into(),
    };
    vec![
        format!(
            "Security delay: {}.{:02} seconds",
            c.delay / 100,
            c.delay % 100
        ),
        format!("Encryption it takes: {}", encryption.join(", ")),
        format!(
            "Codes: access code can be changed: {}, passcode can be changed: {}, codes can be removed: {}",
            yes(setting::ACCESS_CODE_CAN_CHANGE),
            yes(setting::PASSCODE_CAN_CHANGE),
            if c.has(setting::NO_DEFAULT_ACCESS_CODE) {
                "no"
            } else {
                "yes"
            }
        ),
        format!(
            "Backup allowed: {}, importing keys allowed: {}, files allowed: {}",
            yes(setting::BACKUP),
            yes(setting::IMPORT),
            if c.has(setting::NO_FILES) {
                "no"
            } else {
                "yes"
            }
        ),
        format!("Backup: {backup}"),
        match c.usable() {
            Ok(()) => "Derives keys (BIP32): yes".into(),
            Err(e) => format!("Cannot be a wallet here: {e}"),
        },
        match c.passcode_set {
            Some(is) => format!("Passcode: {}", set(is)),
            None => "Passcode: its firmware does not say whether one is set".into(),
        },
    ]
}

/// The card read more closely, one line per finding; `None`: not a Tangem
/// card. `ask` gives the access code, asked again after a wrong one;
/// `None`: none typed, and only what needs none is told.
pub fn inspect(
    link: &mut dyn Link,
    ask: &mut dyn FnMut() -> Option<Zeroizing<String>>,
) -> Option<Vec<String>> {
    let mut s = select(Box::new(Borrowed(link)))?;
    let mut out = Vec::new();
    if let Err(e) = read(&mut s, ask, &mut out) {
        out.push(match e {
            Error::Cancelled => "Its wallets are not read without the access code".into(),
            e => format!("Reading stopped: {e}"),
        });
    }
    Some(out.into_iter().map(line).collect())
}

fn read(
    s: &mut Session,
    ask: &mut dyn FnMut() -> Option<Zeroizing<String>>,
    out: &mut Vec<String>,
) -> Result<(), Error> {
    let mut ask = |_| ask().ok_or(Error::Cancelled);
    match s.read_card() {
        Ok(_) => {}
        Err(Error::AccessCode) => {
            out.push(LOCKED.into());
            s.with_code(CodeKind::Access, &mut ask, &mut |s| s.read_card().map(drop))?;
            out.clear();
        }
        Err(e) => return Err(e),
    }
    let Some(card) = s.card() else {
        return Ok(());
    };
    out.push(summary(card));
    out.extend(settings(card));
    let usable = card.usable().is_ok();
    let wallets = s.wallets_asking(&mut ask)?;
    if wallets.is_empty() {
        out.push("No wallets".into());
    }
    for w in &wallets {
        out.push(format!(
            "Wallet {}: {}, {}, {}{}",
            w.index,
            w.curve,
            if w.imported {
                "imported"
            } else {
                "made on the card"
            },
            if w.backed_up {
                "backed up"
            } else {
                "not backed up"
            },
            w.master.map_or(String::new(), |m| {
                format!(", master fingerprint {}", m.master().fingerprint())
            })
        ));
    }
    if let Some((index, master)) = wallets.iter().find_map(|w| Some((w.index, w.master?)))
        && usable
    {
        derivations(s, index, &master, out)?;
    }
    Ok(())
}

fn derivations(
    s: &mut Session,
    index: u8,
    master: &Node,
    out: &mut Vec<String>,
) -> Result<(), Error> {
    let path = |p| DerivationPath::from_str(p).expect("our own paths");
    let account = "84'/0'/0'";
    match s.xpub(index, master, &path(account)) {
        Ok(x) => out.push(format!(
            "Wallet {index}: [{}/{account}]{x}",
            master.master().fingerprint()
        )),
        Err(e @ (Error::NoKey(_) | Error::Refused(_))) => out.push(format!("m/{account}: {e}")),
        Err(e) => return Err(e),
    }
    for p in PATHS {
        out.push(match s.derive(index, master, &path(p)) {
            Ok(_) => format!("Derives m/{p}: yes"),
            Err(Error::NoKey(_)) => format!("Derives m/{p}: no"),
            Err(e @ Error::Refused(_)) => format!("Derives m/{p}: no, {e}"),
            Err(e) => return Err(e),
        });
    }
    Ok(())
}
