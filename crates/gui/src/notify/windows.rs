//! Windows: toast notifications. Windows shows them only for a program it
//! knows by an id, so while notifications are on a registry key of the user
//! names Gallium (`KEY`); turned off, the key is removed. One thread makes
//! the calls, so a slow system never holds up the windows; clicks come on
//! threads of the system's and are only passed on.

use std::collections::VecDeque;
use std::sync::mpsc::{Receiver, Sender, channel};

use windows::Data::Xml::Dom::XmlDocument;
use windows::Foundation::TypedEventHandler;
use windows::UI::Notifications::{
    NotificationSetting, ToastNotification, ToastNotificationManager, ToastNotifier,
};
use windows::core::{HRESULT, HSTRING, Result, h};
use windows_registry::CURRENT_USER;

use super::Answer;

pub const WHY_BLOCKED: &str = "Allow Gallium in Windows Settings → System → Notifications.";

/// The id Windows knows Gallium's notifications by.
const APP: &HSTRING = h!("org.gallium.wallet");
/// Under HKEY_CURRENT_USER; ends with `APP`.
const KEY: &str = r"Software\Classes\AppUserModelId\org.gallium.wallet";
/// "Element not found": Windows has no setting for a program that has not
/// shown any notification yet.
const NOT_FOUND: HRESULT = HRESULT(0x8007_0490_u32 as i32);
/// Kept, so that a click on them is still heard; older ones are let go.
const REMEMBERED: usize = 50;
/// No sound, as on the other systems. The two texts are filled in as
/// nodes, never as markup.
const TOAST: &HSTRING = h!(
    r#"<toast><visual><binding template="ToastGeneric"><text/><text/></binding></visual><audio silent="true"/></toast>"#
);

enum Call {
    Check,
    Show {
        id: String,
        title: String,
        body: String,
    },
    Forget,
}

pub struct System {
    calls: Sender<Call>,
    answers: Receiver<Answer>,
}

impl System {
    pub fn new() -> Option<Self> {
        let (calls, todo) = channel();
        let (tx, answers) = channel();
        std::thread::Builder::new()
            .name("notifications".into())
            .spawn(move || work(&todo, &tx))
            .ok()?;
        Some(System { calls, answers })
    }

    /// Windows does not ask the user: they are on until turned off there.
    pub fn ask(&self) {
        self.check();
    }

    pub fn check(&self) {
        let _ = self.calls.send(Call::Check);
    }

    pub fn show(&self, id: &str, title: &str, body: &str) {
        let _ = self.calls.send(Call::Show {
            id: id.into(),
            title: title.into(),
            body: body.into(),
        });
    }

    /// Removes the registry key.
    pub fn forget(&self) {
        let _ = self.calls.send(Call::Forget);
    }

    pub fn answers(&self) -> Vec<Answer> {
        self.answers.try_iter().collect()
    }
}

fn work(todo: &Receiver<Call>, answers: &Sender<Answer>) {
    let mut shown = VecDeque::new();
    for call in todo {
        let told = match call {
            Call::Check => {
                let ok = notifier().and_then(|n| allowed(&n)).unwrap_or(false);
                answers.send(Answer::Allowed(ok))
            }
            Call::Show { id, title, body } => match show(id, &title, &body, answers) {
                Ok(t) => {
                    if shown.len() == REMEMBERED {
                        shown.pop_front();
                    }
                    shown.push_back(t);
                    Ok(())
                }
                Err(_) => answers.send(Answer::Allowed(false)),
            },
            Call::Forget => {
                shown.clear();
                let _ = CURRENT_USER.remove_tree(KEY);
                Ok(())
            }
        };
        if told.is_err() {
            return;
        }
    }
}

/// Registers Gallium for this user, if it is not yet.
fn notifier() -> Result<ToastNotifier> {
    CURRENT_USER
        .create(KEY)?
        .set_string("DisplayName", "Gallium")?;
    ToastNotificationManager::CreateToastNotifierWithId(APP)
}

fn allowed(n: &ToastNotifier) -> Result<bool> {
    match n.Setting() {
        Ok(s) => Ok(s == NotificationSetting::Enabled),
        Err(e) if e.code() == NOT_FOUND => Ok(true),
        Err(e) => Err(e),
    }
}

fn show(
    id: String,
    title: &str,
    body: &str,
    answers: &Sender<Answer>,
) -> Result<ToastNotification> {
    let xml = XmlDocument::new()?;
    xml.LoadXml(TOAST)?;
    let texts = xml.GetElementsByTagName(h!("text"))?;
    for (i, t) in (0..).zip([title, body]) {
        let node = xml.CreateTextNode(&HSTRING::from(t))?;
        texts.Item(i)?.AppendChild(&node)?;
    }
    let toast = ToastNotification::CreateToastNotification(&xml)?;
    let tx = answers.clone();
    toast.Activated(&TypedEventHandler::new(move |_, _| {
        let id = id.clone();
        let _ = tx.send(Answer::Clicked { id, token: None });
        Ok(())
    }))?;
    let tx = answers.clone();
    toast.Failed(&TypedEventHandler::new(move |_, _| {
        let _ = tx.send(Answer::Allowed(false));
        Ok(())
    }))?;
    notifier()?.Show(&toast)?;
    Ok(toast)
}
