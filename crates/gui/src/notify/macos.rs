//! macOS: the UserNotifications framework. While Gallium is the active
//! program macOS shows none of its notifications (its default, kept) but
//! the test one, which is asked for in Gallium.
//! Answers come on threads of the system's and are only passed on.

#![allow(unsafe_code)]

use std::ptr::NonNull;
use std::sync::mpsc::{Receiver, Sender, channel};

use block2::{DynBlock, RcBlock};
use objc2::rc::Retained;
use objc2::runtime::{Bool, NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{AllocAnyThread, DefinedClass, define_class, msg_send};
use objc2_foundation::{NSBundle, NSError, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNAuthorizationStatus, UNMutableNotificationContent, UNNotification,
    UNNotificationPresentationOptions, UNNotificationRequest, UNNotificationResponse,
    UNNotificationSettings, UNUserNotificationCenter, UNUserNotificationCenterDelegate,
};

use super::Answer;

pub const WHY_BLOCKED: &str = "Allow Gallium in System Settings → Notifications.";

define_class!(
    // SAFETY: NSObject has no subclassing requirements; no Drop impl.
    #[unsafe(super(NSObject))]
    #[name = "GalliumNotificationDelegate"]
    #[ivars = Sender<Answer>]
    struct Delegate;

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for Delegate {}

    // SAFETY: the methods have the signatures the protocol declares.
    unsafe impl UNUserNotificationCenterDelegate for Delegate {
        /// Asked only while Gallium is the active program.
        #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
        fn will_present(
            &self,
            _center: &UNUserNotificationCenter,
            notification: &UNNotification,
            done: &DynBlock<dyn Fn(UNNotificationPresentationOptions)>,
        ) {
            let id = notification.request().identifier().to_string();
            done.call((if id.starts_with(super::TEST) {
                UNNotificationPresentationOptions::Banner | UNNotificationPresentationOptions::List
            } else {
                UNNotificationPresentationOptions::empty()
            },));
        }

        #[unsafe(method(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:))]
        fn did_receive(
            &self,
            _center: &UNUserNotificationCenter,
            response: &UNNotificationResponse,
            done: &DynBlock<dyn Fn()>,
        ) {
            let id = response.notification().request().identifier().to_string();
            let _ = self.ivars().send(Answer::Clicked { id, token: None });
            done.call(());
        }
    }
);

pub struct System {
    center: Retained<UNUserNotificationCenter>,
    /// The center does not keep it alive.
    _delegate: Retained<Delegate>,
    tx: Sender<Answer>,
    rx: Receiver<Answer>,
}

impl System {
    /// None outside an app bundle (`cargo run`): the framework raises an
    /// exception there.
    pub fn new() -> Option<Self> {
        NSBundle::mainBundle().bundleIdentifier()?;
        let (tx, rx) = channel();
        let this = Delegate::alloc().set_ivars(tx.clone());
        // SAFETY: NSObject's init on a freshly allocated object.
        let delegate: Retained<Delegate> = unsafe { msg_send![super(this), init] };
        let center = UNUserNotificationCenter::currentNotificationCenter();
        center.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        Some(System {
            center,
            _delegate: delegate,
            tx,
            rx,
        })
    }

    pub fn ask(&self) {
        let tx = self.tx.clone();
        let done = RcBlock::new(move |ok: Bool, _: *mut NSError| {
            let _ = tx.send(Answer::Allowed(ok.as_bool()));
        });
        self.center
            .requestAuthorizationWithOptions_completionHandler(
                UNAuthorizationOptions::Alert,
                &done,
            );
    }

    pub fn check(&self) {
        let tx = self.tx.clone();
        let done = RcBlock::new(move |s: NonNull<UNNotificationSettings>| {
            // SAFETY: valid for the duration of the call.
            let status = unsafe { s.as_ref() }.authorizationStatus();
            let _ = tx.send(Answer::Allowed(
                status == UNAuthorizationStatus::Authorized
                    || status == UNAuthorizationStatus::Provisional,
            ));
        });
        self.center
            .getNotificationSettingsWithCompletionHandler(&done);
    }

    pub fn show(&self, id: &str, title: &str, body: &str) {
        let c = UNMutableNotificationContent::new();
        c.setTitle(&NSString::from_str(title));
        c.setBody(&NSString::from_str(body));
        let r = UNNotificationRequest::requestWithIdentifier_content_trigger(
            &NSString::from_str(id),
            &c,
            None,
        );
        self.center
            .addNotificationRequest_withCompletionHandler(&r, None);
    }

    /// Nothing of Gallium's is set up in the system.
    pub fn forget(&self) {}

    pub fn answers(&self) -> Vec<Answer> {
        self.rx.try_iter().collect()
    }
}
