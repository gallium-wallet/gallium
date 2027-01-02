//! The pipe protocol between Gallium (the main app) and Gallium Signer.
//!
//! The launcher starts the signer when the main app asks for it and gives
//! the app the other ends of the signer's stdin (calls) and stdout (replies
//! and events) (`gallium_harden::launch`): length-prefixed JSON frames
//! ([`frame`]), identical on macOS, Linux and Windows. There is no socket,
//! file or other rendezvous point another process could connect to; the
//! signer's stderr stays free for diagnostics.
//!
//! Session rules, enforced on the signer side by [`Gate`] before the signer
//! sees a call:
//! - the first call is [`Request::Hello`] with this crate's [`VERSION`];
//! - call ids strictly increase;
//! - any violation, malformed frame or oversized frame ends the session (the
//!   signer answers with an error if it can tell which call it was, then
//!   stops reading). There is no recovery inside a session: the main app
//!   asks for a new signer.
//!
//! When the main app closes the signer's stdin (on exit, or because it
//! died), the signer quits; when the user switches the device off, the
//! signer sends [`Event::Closing`] and exits.
//!
//! The signer's messages to and from the radio ([`radio`]) go the same way,
//! passed on by the app.

pub mod frame;
pub mod radio;

use std::io::{self, Read, Write};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use gallium_harden::launch;

pub use gallium_core::persist::WalletData;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Protocol version; both sides must use the same one.
pub const VERSION: u32 = 37;

/// Longest accepted name in [`Request::Hello`].
pub const MAX_NAME: usize = 64;

/// Longest token of the desktop's ([`token_ok`]).
pub const MAX_TOKEN: usize = 1024;

/// An open wallet on the signer, numbered by the signer for this session.
pub type WalletId = u32;

/// A seed (or keys) the signer keeps for the wallet wizard: from
/// [`Request::EnterSeed`], [`Request::EnterShares`], [`Request::NewSeed`],
/// [`Request::EnterKeys`] or [`Request::EnterBrain`], until a wallet is
/// made from it, it has swept, or [`Request::ForgetSeed`].
pub type SeedId = u32;

/// Most seeds the signer keeps at once (a multisig may use several).
pub const MAX_HELD: usize = 16;

/// Most keys in one [`Request::EnterKeys`].
pub const MAX_KEYS: usize = 100;

/// Most accounts in one [`Request::ReadAccounts`].
pub const MAX_READ_ACCOUNTS: usize = 40;

/// Most accounts in one [`Request::CreateFromSeed`].
pub const MAX_ACCOUNTS: usize = 32;

/// An account to create from a seed: a standard one (`script_type`,
/// `account`), or one at a custom `path` (then `account` is ignored).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AccountSpec {
    pub script_type: String,
    pub account: u32,
    pub path: Option<String>,
}

/// A standard account of a kept seed, for looking it up on the server.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AccountKey {
    pub script_type: String,
    pub account: u32,
    /// `84'/0'/0'` (no `m/`).
    pub path: String,
    /// Empty for an old Electrum seed (see `old_mpk`).
    pub xpub: String,
    pub fingerprint: String,
    /// An old Electrum seed's master public key (128 hex digits): not
    /// BIP32, so no `xpub` or `path`; its script type is `legacy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_mpk: Option<String>,
}

/// A private key the signer keeps: its public key (hex), for looking it
/// up on the server.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HeldKey {
    pub pubkey: String,
    pub compressed: bool,
}

/// A SATSCARD's slot as read without its code.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SatscardSlot {
    /// `"unused"`, `"sealed"` (its key still secret) or `"unsealed"`.
    pub state: String,
    /// Its native segwit address; for a sealed slot other than the active
    /// one only its ends (`bc1q…___…`), as the card gives no more.
    pub address: String,
}

/// A kept key to put in a new wallet, watched as these script types.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeySpec {
    pub pubkey: String,
    pub script_types: Vec<String>,
}

/// A call from the main app to the signer.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub id: u64,
    pub req: Request,
}

/// Calls marked *device* wait for the user on the signer (password,
/// review); the signer takes one of them at a time and answers others
/// with [`ErrorCode::Busy`]. The rest are answered right away.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// The first call: protocol version and the app's name and version.
    Hello {
        version: u32,
        app: String,
    },
    /// Answered with the same nonce by the signer's UI thread (it is alive).
    Ping {
        nonce: u64,
    },
    /// Bring the device window to the front.
    Show,
    /// The answer to [`Event::WantsFront`]: the desktop's token to come to
    /// the front with ([`token_ok`]), none if it gave none; answered with
    /// [`Response::Shown`].
    Front {
        token: Option<String>,
    },
    /// Open the signer's Settings window (devices, policies), answered
    /// with [`Response::Shown`]. Changes there are made by the user on
    /// the signer only.
    ShowSettings,
    /// The devices and features that can be turned off, answered with
    /// [`Response::Switches`].
    Switches,
    /// Turns a device or feature off at once, or (*device*) on once the
    /// user confirms it on the signer; answered with
    /// [`Response::Switches`].
    SetSwitch {
        id: String,
        on: bool,
    },
    /// The wallet files in the signer's wallets folder.
    ListWallets,
    /// *Device*: a new demo wallet; its password is set on the device.
    CreateWallet {
        name: String,
        dust: u64,
    },
    /// *Device*: a new watch-only wallet on `network` watching `items`
    /// (extended public keys, descriptors or addresses, one per entry;
    /// plain xpubs derive `script_type` addresses). The device shows what
    /// will be watched, then asks for the password.
    CreateWatchOnly {
        name: String,
        network: String,
        items: Vec<String>,
        script_type: String,
        dust: u64,
    },
    /// *Device*: adds extended public keys, descriptors or addresses to a
    /// wallet, after showing them. Answered with the new keychains.
    AddWatch {
        wallet: WalletId,
        items: Vec<String>,
        script_type: String,
    },
    /// *Device*: takes a single watched address out of a wallet, after
    /// showing it: the next save leaves it out. Answered with
    /// [`Response::WatchRemoved`].
    RemoveWatch {
        wallet: WalletId,
        address: String,
    },
    /// *Device*: the seed words (and passphrase) are typed on the signer
    /// and checked. The signer keeps the seed (in memory, one at a time)
    /// for [`Request::CreateFromSeed`] and answers with
    /// [`Response::SeedReady`]: the fingerprint and the extended public
    /// keys of the standard accounts, so the app can look them up.
    EnterSeed {
        words: u32,
        passphrase: bool,
        network: String,
        /// An Electrum seed (12, 13, 24 or 25 words): its type is found
        /// from the words; a phrase that is valid BIP39 too is asked
        /// about on the signer.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        electrum: bool,
        /// An old Electrum seed (12 or 24 words) typed as its 32 or 64
        /// hex digits instead of words; it has no passphrase.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        hex: bool,
    },
    /// *Device*: a new random seed. The signer collects randomness from
    /// the user (mouse moves and keys) and mixes it with the computer's,
    /// shows the words, asks for some of them back, then keeps the seed
    /// like [`Request::EnterSeed`].
    NewSeed {
        words: u32,
        passphrase: bool,
        network: String,
        /// An Electrum seed of this type (`standard` or `segwit`, as
        /// Electrum names them), made as Electrum makes them (12 or 13
        /// words); then `words` is not used.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        electrum: Option<String>,
    },
    /// *Device*: a new wallet from the seed the signer keeps, with these
    /// accounts. The device shows each account's first address, then
    /// asks for the file's password. The seed is forgotten afterwards.
    CreateFromSeed {
        seed: SeedId,
        name: String,
        accounts: Vec<AccountSpec>,
        dust: u64,
        /// The seed goes in a new key file of its own (its own password,
        /// asked first), not in the wallet file. A seed read from a key
        /// file ([`Request::OpenKeyFile`]) stays in that file either way.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        key_file: bool,
    },
    /// *Device*: SLIP-39 Shamir shares (`words` each: 20 or 33) typed on
    /// the signer, one share after another until there are enough, then
    /// the passphrase if any. Kept and answered like [`Request::EnterSeed`].
    EnterShares {
        words: u32,
        passphrase: bool,
        network: String,
    },
    /// *Device*: private keys (WIF) pasted or typed on the signer, one at
    /// a time. Kept; answered with [`Response::KeysReady`].
    EnterKeys {
        network: String,
    },
    /// *Device*: a brain wallet's phrase, typed on the signer. Its key
    /// (SHA-256 of the phrase) is kept, compressed and uncompressed, for
    /// a sweep only. Answered with [`Response::KeysReady`].
    EnterBrain {
        network: String,
    },
    /// *Device*: a new wallet from kept keys, each watched as the given
    /// script types. Shows the addresses, then asks for the password.
    CreateFromKeys {
        seed: SeedId,
        name: String,
        keys: Vec<KeySpec>,
        dust: u64,
    },
    /// *Device*: a new wallet of private keys with none in it yet (they
    /// are imported later, [`Request::ImportKeys`]). Asks for the password.
    CreateEmptyKeys {
        name: String,
        network: String,
        dust: u64,
    },
    /// *Device*: reads the SATSCARD held on an NFC reader without its
    /// code: every slot's state and address (the active slot's checked
    /// against the card's signature, and the card against Coinkite's
    /// factory). Answered with [`Response::Satscard`].
    ReadSatscard {
        network: String,
    },
    /// *Device*: the private keys of SATSCARD `card` (its ident, from
    /// [`Response::Satscard`]) to sweep: with `unseal`, the active slot is
    /// unsealed first, after the user agrees on the signer; then every
    /// unsealed slot's key. The card's code is typed on the signer. Kept
    /// like [`Request::EnterKeys`] for one sweep; answered with
    /// [`Response::KeysReady`].
    SatscardKeys {
        network: String,
        card: String,
        unseal: bool,
    },
    /// *Device*: reads a hardware wallet's accounts (`device`, an id of
    /// `gallium_core::types::DEVICES`): a QR device's export with the
    /// signer's camera (`"passport"`), or a USB device's keys
    /// (`"bitbox02"`). The signer keeps the accounts (public keys only)
    /// like a seed and answers [`Response::SeedReady`];
    /// [`Request::CreateFromSeed`] then makes a wallet that signs on that
    /// device. `via`: the way the user chose to connect it (a Trezor
    /// only); without it the signer finds the device, or asks.
    DeviceAccounts {
        device: String,
        network: String,
        /// The device's own export files, their text, in place of the
        /// device (a Coldcard's memory card): public keys, which the user
        /// compares by their first addresses when the wallet is made.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        exports: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        via: Option<Via>,
    },
    /// More standard accounts (no `path`) of a kept seed, answered with
    /// [`Response::Accounts`]: the ones after those in
    /// [`Response::SeedReady`], when the last of them has history. *Device*
    /// for a hardware wallet's: it is read again, `via` as in
    /// [`Request::DeviceAccounts`].
    ReadAccounts {
        seed: SeedId,
        accounts: Vec<AccountSpec>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        via: Option<Via>,
    },
    /// The extended public key of a kept seed at `path` (e.g.
    /// `48'/0'/0'/2'`), as `[fingerprint/path]xpub`, for a multisig.
    SeedKey {
        seed: SeedId,
        path: String,
    },
    /// *Device*: a new multisig wallet: `descriptor`
    /// (`wsh(sortedmulti(…))` or `sh(wsh(sortedmulti(…)))`) with the kept
    /// `seeds` that are some of its keys (their secrets go in the file;
    /// the other keys sign elsewhere). Shows the keys and the first
    /// address, then asks for the password.
    CreateMultisig {
        name: String,
        network: String,
        descriptor: String,
        seeds: Vec<SeedId>,
        dust: u64,
        /// Keys on hardware wallets: master fingerprint → device id. The
        /// signer shows them; they sign on those devices.
        #[serde(default)]
        devices: std::collections::BTreeMap<String, String>,
        /// Those of `seeds` that go in new key files of their own (each
        /// with its own password) instead of the wallet file. Seeds read
        /// from key files stay in them.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        key_files: Vec<SeedId>,
    },
    /// *Device*: a new password for the wallet's key file holding seed
    /// `key` (master fingerprint): asks the current one, then the new one
    /// twice. Answered with [`Response::PasswordChanged`].
    KeyFilePassword {
        wallet: WalletId,
        key: String,
    },
    /// The key files the signer finds (its `keys` folder, then a
    /// `Gallium Keys` folder on each drive). Answered with
    /// [`Response::KeyFiles`].
    ListKeyFiles,
    /// *Device*: unlocks the key file `id` (asks its password) and keeps
    /// its seed like [`Request::EnterSeed`], answered with
    /// [`Response::SeedReady`]. A wallet made from it signs with that key
    /// file, wherever it is then.
    OpenKeyFile {
        id: String,
        network: String,
    },
    /// *Device*: keeps the seed of an open wallet (unlocked first; not a
    /// multisig, a hardware wallet's or an Electrum seed) as a key for a
    /// new multisig, answered with [`Response::SeedReady`] without
    /// accounts. Only [`Request::SeedKey`] and [`Request::CreateMultisig`]
    /// take it, and it is forgotten when the wallet is locked or closed.
    WalletSeed {
        wallet: WalletId,
    },
    /// *Device*: an open wallet's hardware wallet (`key`: the one, or the
    /// key file, holding this multisig key, by fingerprint) signs for made-up coins at the
    /// wallet's first addresses; the signer checks the signatures and
    /// answers [`Response::SigningTested`]. They stay on the signer.
    TestSigning {
        wallet: WalletId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<String>,
    },
    /// *Device*: reviews and signs a PSBT with kept keys (a brain wallet
    /// sweep). Outputs paying the open wallet `to` are shown as going there.
    SignHeld {
        seed: SeedId,
        psbt: String,
        to: Option<WalletId>,
    },
    /// The signer forgets a kept seed or keys (the wizard was closed).
    ForgetSeed {
        seed: SeedId,
    },
    /// *Device* if encrypted: opens a wallet file (a name from
    /// [`Response::Wallets`], never a path). An unencrypted file opens in
    /// the background, without bringing the device up or a result page;
    /// an encrypted one asks for its password on the device.
    OpenWallet {
        file: String,
        /// Opened again for an app that already shows it (a new signer
        /// session). The signer treats it like any open.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        quiet: bool,
    },
    /// *Device*: renames a wallet file that is not open (the name inside
    /// it; the file name stays). The signer shows both names and, for an
    /// encrypted file, asks for its password (the name is part of what
    /// the encryption protects).
    RenameWallet {
        file: String,
        name: String,
    },
    /// *Device*: deletes a wallet file that is not open, once confirmed on
    /// the signer (hold ✓). The file is moved to the wallets folder's
    /// `deleted` folder, not erased.
    DeleteWallet {
        file: String,
    },
    /// Writes the wallet's public data. Its keys must be the ones the signer
    /// knows; the signer adds the vault. The chain cache is stored as is.
    SaveWallet {
        wallet: WalletId,
        data: Box<WalletData>,
    },
    CloseWallet {
        wallet: WalletId,
    },
    /// Forgets the unlocked keys; the next use asks for the password.
    LockWallet {
        wallet: WalletId,
    },
    /// *Device*: set, change or remove the password.
    ChangePassword {
        wallet: WalletId,
    },
    /// *Device*: the seed words, on the device's screen only.
    ShowSeed {
        wallet: WalletId,
    },
    /// *Device* if locked: a new account (standard `account` number, or a
    /// custom `path`); answers with its xpub.
    AddAccount {
        wallet: WalletId,
        script_type: String,
        account: u32,
        path: Option<String>,
    },
    /// *Device*: WIF keys to keep in the vault. Gallium sends none: the
    /// signer asks for them on its own screen (keys given here are still
    /// taken, for tests and scripts).
    ImportKeys {
        wallet: WalletId,
        keys: Vec<String>,
        script_types: Vec<String>,
    },
    /// *Device*: a new random private key for a wallet of private keys,
    /// watched as `script_type`. The signer shows the key for its backup
    /// and its address, then adds it like [`Request::ImportKeys`] and
    /// answers [`Response::Imported`] (one key).
    NewKey {
        wallet: WalletId,
        script_type: String,
    },
    /// *Device*: signs a message with the key of one of the wallet's
    /// addresses, after showing both.
    SignMessage {
        wallet: WalletId,
        address: String,
        message: String,
    },
    /// *Device*: reviews a PSBT (base64) from its own data and signs it
    /// after hold-to-sign.
    SignPsbt {
        wallet: WalletId,
        psbt: String,
        /// A multisig key on a hardware wallet (its master fingerprint,
        /// one of the wallet's `key_devices`): that device signs, after
        /// the signer's own review. None: the wallet's own keys.
        #[serde(default)]
        key: Option<String>,
    },
    /// *Device*: shows one of the wallet's addresses (groups of four, its
    /// path, compartment and a QR code). The signer derives it itself and
    /// refuses addresses that are not the wallet's. With `on_device`, a
    /// hardware wallet's address goes straight to the hardware wallet: a
    /// USB one shows it on its screen, a QR one (Passport) gets it as a QR
    /// code to scan with its Verify Address.
    ShowAddress {
        wallet: WalletId,
        address: String,
        #[serde(default)]
        on_device: bool,
        /// A multisig's address: the hardware wallet with this key (one of
        /// the wallet's `key_devices`) shows it.
        #[serde(default)]
        key: Option<String>,
    },
    /// *Device*: the private keys of some of the wallet's addresses. The
    /// signer asks once (hold ✓) for all of them, then lists them in a
    /// window of its own to copy from; the keys never come back here.
    /// Addresses whose key the signer does not hold (hardware wallet,
    /// multisig, watched) are listed as such. Answered with
    /// [`Response::KeysExported`].
    ExportKeys {
        wallet: WalletId,
        addresses: Vec<String>,
    },
    /// *Device*: a hardware wallet's extended public key at `path`
    /// (`48'/0'/0'/2'`), as `[fingerprint/path]xpub`, for a multisig.
    /// Answered with [`Response::SeedKey`].
    DeviceKey {
        device: String,
        network: String,
        path: String,
        /// As in [`Request::DeviceAccounts`].
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        exports: Vec<String>,
    },
    /// From the radio, passed on by the app. Never answered.
    Radio {
        msg: radio::FromRadio,
    },
}

/// How a hardware wallet is connected.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Via {
    Usb,
    Bluetooth,
}

/// What the signer sends: the answer to a call, or something that happened
/// on the device.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    Response {
        id: u64,
        res: Response,
    },
    Event {
        event: Event,
    },
    /// For the radio: the app passes it on ([`radio::Relay`]).
    Radio {
        msg: radio::ToRadio,
    },
}

/// A device or feature the signer can turn off (its Settings → Devices).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Switch {
    pub id: String,
    pub name: String,
    pub on: bool,
}

impl Switch {
    /// How it is reached or what it is for, as both Settings say it.
    pub fn about(&self) -> &'static str {
        switch_about(&self.id)
    }
}

/// [`Switch::about`] by id ("" for an unknown one).
pub fn switch_about(id: &str) -> &'static str {
    match id {
        "passport" | "keycard-shell" | "coldcard-q" => "Air-gapped: QR codes, read with the camera",
        "bitbox02" | "ledger" => "Over USB",
        "coldcard" => "Over USB, or files on a memory card",
        "trezor" => "Over USB; the Safe 7 over Bluetooth too",
        "tapsigner" => "NFC card (also SATSCHIP); no screen",
        "tangem" => "NFC card or ring; no screen",
        "keycard" => "NFC card; no screen",
        "camera" => "Reads QR codes, e.g. Passport's",
        "nfc" => "Card readers: TAPSIGNER, SATSCARD, Tangem, Keycard",
        "bluetooth" => "Hardware wallets without a cable",
        "bluetooth-window" => "What is connected over Bluetooth, and an X to end it",
        "screen-reader" => {
            "Lets one read the signer aloud. Off: other programs cannot use the same way to read or press anything in it. Counts from the signer's next start"
        }
        _ => "",
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WalletFile {
    /// File name inside the wallets folder.
    pub file: String,
    pub name: String,
    pub network: String,
    pub demo: bool,
    pub encrypted: bool,
    /// Last modified, Unix seconds.
    pub modified: u64,
}

/// A key file the signer found (see [`Request::ListKeyFiles`]).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeyFileInfo {
    pub id: String,
    pub label: String,
    pub network: String,
    pub fingerprint: String,
    /// Where: "this computer" or the drive's name.
    pub place: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Imported {
    /// The key's public key (hex), or why it was not imported.
    pub pubkey: Option<String>,
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    Hello {
        version: u32,
        signer: String,
    },
    Pong {
        nonce: u64,
    },
    Shown,
    Switches {
        switches: Vec<Switch>,
    },
    Wallets {
        /// The folder, for display.
        dir: String,
        wallets: Vec<WalletFile>,
    },
    KeyFiles {
        files: Vec<KeyFileInfo>,
    },
    /// A wallet was created or opened: its public data (no vault).
    Opened {
        wallet: WalletId,
        file: String,
        encrypted: bool,
        data: Box<WalletData>,
    },
    Saved,
    Closed,
    Renamed {
        name: String,
    },
    /// Where the file went.
    Deleted {
        to: String,
    },
    Locked,
    PasswordChanged {
        encrypted: bool,
    },
    SeedShown,
    Account {
        name: String,
        xpub: String,
        path: String,
        fingerprint: String,
        script_type: String,
    },
    Imported {
        keys: Vec<Imported>,
    },
    /// Keychains added by [`Request::AddWatch`], in their saved form, and
    /// the items that were refused (with why).
    Watched {
        keychains: Vec<gallium_core::persist::KeychainData>,
        errors: Vec<String>,
    },
    /// The address of [`Request::RemoveWatch`] is not watched any more.
    WatchRemoved,
    /// A seed is kept on the signer as `seed`: its master fingerprint
    /// (with the passphrase, if one was typed) and, for a typed seed, the
    /// standard accounts 0 to 4 of every script type.
    SeedReady {
        seed: SeedId,
        fingerprint: String,
        passphrase: bool,
        accounts: Vec<AccountKey>,
        /// An Electrum seed's type (Electrum's name: `standard`,
        /// `segwit`, …); then `accounts` is its one account, and a wallet
        /// made from it has only that one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        electrum: Option<String>,
        /// Whether the hardware wallet asks for a passphrase, each opening
        /// a wallet of its own (none: not known, or no device).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        asks_passphrase: Option<bool>,
    },
    /// The accounts asked for with [`Request::ReadAccounts`]; a hardware
    /// wallet leaves out the types it does not do.
    Accounts {
        accounts: Vec<AccountKey>,
    },
    /// Keys are kept on the signer as `seed`.
    KeysReady {
        seed: SeedId,
        keys: Vec<HeldKey>,
    },
    /// A SATSCARD as read ([`Request::ReadSatscard`]).
    Satscard {
        /// The card's ident (`ABCDE-FGHIJ-KLMNO-PQRST`).
        card: String,
        version: String,
        /// The slot to unseal next.
        active: u32,
        slots: Vec<SatscardSlot>,
    },
    /// A kept seed's key for a multisig: `[fingerprint/path]xpub`.
    SeedKey {
        key: String,
    },
    SeedForgotten,
    MessageSigned {
        signature: String,
    },
    PsbtSigned {
        psbt: String,
    },
    AddressShown,
    /// The device can sign for the wallet ([`Request::TestSigning`]).
    SigningTested,
    /// How many private keys the signer's window lists.
    KeysExported {
        count: u32,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The call broke the session rules; the session ends.
    Protocol,
    /// Different protocol versions; the session ends.
    Version,
    /// The user said no on the device.
    Rejected,
    /// Another device call is waiting for the user.
    Busy,
    /// The call was understood but could not be done (unknown wallet,
    /// refused data, file error…).
    Failed,
    /// Something failed inside the signer.
    Internal,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    /// The user switched the device off; the signer exits after this.
    Closing,
    /// macOS: the signer ends, as a part of the system kept it busy without
    /// end.
    StoppedItself,
    /// Linux, on its first run: the signer ends to start again without what
    /// screen readers need.
    Restarting,
    /// A device or feature was turned on or off in the signer's own
    /// Settings: ask [`Request::Switches`] again.
    SwitchesChanged,
    /// Linux with Wayland: a window of the signer wants to come to the
    /// front, which takes a token only the program the user is in gets.
    /// Answered with [`Request::Front`].
    WantsFront,
}

/// What a reader thread delivers.
#[derive(Debug)]
pub enum Incoming<T> {
    Msg(T),
    /// The stream ended: `None` cleanly (the other side closed it), or why
    /// it was abandoned. Nothing follows.
    End(Option<String>),
}

fn name_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_NAME && s.chars().all(|c| !c.is_control())
}

/// Whether a desktop's token is plain printable text of a sane length: it
/// goes to the window system.
pub fn token_ok(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_TOKEN
        && token.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
}

/// The signer side's session rules (see the crate docs).
#[derive(Default)]
pub struct Gate {
    greeted: bool,
    last_id: Option<u64>,
}

/// Why a call was not admitted: the reply to send. The session ends.
#[derive(Debug, PartialEq, Eq)]
pub struct Refusal {
    pub id: u64,
    pub code: ErrorCode,
    pub message: String,
}

impl Refusal {
    pub fn reply(&self) -> Reply {
        Reply::Response {
            id: self.id,
            res: Response::Error {
                code: self.code,
                message: self.message.clone(),
            },
        }
    }
}

impl Gate {
    pub fn admit(&mut self, call: &Call) -> Result<(), Refusal> {
        let refuse = |code, message: &str| {
            Err(Refusal {
                id: call.id,
                code,
                message: message.into(),
            })
        };
        if self.last_id.is_some_and(|last| call.id <= last) {
            return refuse(ErrorCode::Protocol, "call ids must increase");
        }
        self.last_id = Some(call.id);
        match (&call.req, self.greeted) {
            (Request::Hello { version, app }, false) => {
                if *version != VERSION {
                    return Err(Refusal {
                        id: call.id,
                        code: ErrorCode::Version,
                        message: format!(
                            "protocol version {version} is not supported (signer: {VERSION})"
                        ),
                    });
                }
                if !name_ok(app) {
                    return refuse(ErrorCode::Protocol, "bad app name");
                }
                self.greeted = true;
                Ok(())
            }
            (Request::Hello { .. }, true) => refuse(ErrorCode::Protocol, "hello was already sent"),
            (_, false) => refuse(ErrorCode::Protocol, "the first call must be hello"),
            (Request::Front { token: Some(t) }, true) if !token_ok(t) => {
                refuse(ErrorCode::Protocol, "bad token")
            }
            (_, true) => Ok(()),
        }
    }
}

/// Reads frames of `T`, of at most `max` bytes, on a new thread and hands
/// each to `deliver`, then one final [`Incoming::End`].
fn spawn_reader<R, T, F>(mut r: R, max: usize, mut deliver: F)
where
    R: Read + Send + 'static,
    T: DeserializeOwned,
    F: FnMut(Incoming<T>) -> bool + Send + 'static,
{
    thread::Builder::new()
        .name("pipe-reader".into())
        .spawn(move || {
            loop {
                match frame::read_frame_max::<_, T>(&mut r, max) {
                    Ok(Some(m)) => {
                        if !deliver(Incoming::Msg(m)) {
                            return;
                        }
                    }
                    Ok(None) => {
                        deliver(Incoming::End(None));
                        return;
                    }
                    Err(e) => {
                        deliver(Incoming::End(Some(e.to_string())));
                        return;
                    }
                }
            }
        })
        .expect("spawn pipe reader");
}

enum Out<T> {
    Msg(T),
    Flush(Sender<()>),
}

/// The sending half of a pipe: messages are written as frames by a writer
/// thread, so senders never block on a full pipe. When every clone is
/// dropped (or a write fails) the thread ends and drops the writer, which
/// closes the pipe.
pub struct Outbox<T> {
    tx: Sender<Out<T>>,
}

impl<T> Clone for Outbox<T> {
    fn clone(&self) -> Self {
        Outbox {
            tx: self.tx.clone(),
        }
    }
}

impl<T> Outbox<T> {
    /// Queues `m`; false if the pipe is closed.
    pub fn send(&self, m: T) -> bool {
        self.tx.send(Out::Msg(m)).is_ok()
    }

    /// Waits until everything queued so far is written (at most `d`).
    pub fn flush(&self, d: Duration) -> bool {
        let (tx, rx) = channel();
        self.tx.send(Out::Flush(tx)).is_ok() && rx.recv_timeout(d).is_ok()
    }
}

fn spawn_writer<W, T>(mut w: W) -> Outbox<T>
where
    W: Write + Send + 'static,
    T: Serialize + Send + 'static,
{
    let (tx, rx) = channel::<Out<T>>();
    thread::Builder::new()
        .name("pipe-writer".into())
        .spawn(move || {
            for m in rx {
                match m {
                    Out::Msg(m) => {
                        if frame::write_frame(&mut w, &m).is_err() {
                            return;
                        }
                    }
                    Out::Flush(done) => {
                        let _ = done.send(());
                    }
                }
            }
        })
        .expect("spawn pipe writer");
    Outbox { tx }
}

// ------------------------------------------------------------ signer side

/// The signer's end: reads calls from `r` and answers through the returned
/// sender (written to `w`). Every call has passed the [`Gate`] before it
/// reaches `on_call`; a refused call is answered here and ends the session
/// with `Incoming::End(Some(reason))`. `on_call` runs on the reader thread:
/// forward to the UI thread from there. Flush the outbox before exiting,
/// or the last replies may be lost.
pub fn serve<R, W, F>(r: R, w: W, mut on_call: F) -> Outbox<Reply>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
    F: FnMut(Incoming<Call>) + Send + 'static,
{
    let tx = spawn_writer::<W, Reply>(w);
    let refusals = tx.clone();
    let mut gate = Gate::default();
    spawn_reader::<R, Call, _>(r, frame::MAX_FRAME, move |m| match m {
        Incoming::Msg(call) => match gate.admit(&call) {
            Ok(()) => {
                on_call(Incoming::Msg(call));
                true
            }
            Err(refusal) => {
                refusals.send(refusal.reply());
                on_call(Incoming::End(Some(refusal.message)));
                false
            }
        },
        end => {
            on_call(end);
            false
        }
    });
    tx
}

/// [`serve`] on this process's stdin and stdout. Nothing else may write to
/// stdout in this process: a stray byte breaks the session.
pub fn serve_stdio<F>(on_call: F) -> Outbox<Reply>
where
    F: FnMut(Incoming<Call>) + Send + 'static,
{
    serve(io::stdin(), io::stdout(), on_call)
}

// ------------------------------------------------------------ app side

/// Sends calls, numbered in the order they are queued, from whichever
/// thread: the app's own and the radio's.
#[derive(Clone)]
pub(crate) struct Caller(Arc<Mutex<(Option<Outbox<Call>>, u64)>>);

impl Caller {
    fn new(tx: Outbox<Call>) -> Caller {
        Caller(Arc::new(Mutex::new((Some(tx), 1))))
    }

    /// Queues a call; its id, or `None` if the pipe is closed.
    fn send(&self, req: Request) -> Option<u64> {
        let mut c = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let id = c.1;
        if !c.0.as_ref()?.send(Call { id, req }) {
            return None;
        }
        c.1 += 1;
        Some(id)
    }

    fn close(&self) {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).0 = None;
    }
}

/// The main app's end of a session.
pub struct Client {
    tx: Caller,
    rx: Receiver<Incoming<Reply>>,
}

impl Client {
    /// A session over `r` (the signer's stdout) and `w` (its stdin).
    /// Nothing is sent yet; the first call must be [`Client::hello`].
    /// Without Bluetooth: the signer is told there is none.
    pub fn new<R, W>(r: R, w: W) -> Client
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        Client::with_radio(r, w, |_| Err(io::Error::other("not in this app")))
    }

    /// [`Client::new`] with Bluetooth: `radio` starts the program that uses
    /// it, each time the signer needs it (with its window in a skin of the
    /// signer's, or none).
    pub fn with_radio<R, W, S>(r: R, w: W, radio: S) -> Client
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
        S: FnMut(Option<&str>) -> io::Result<radio::Started> + Send + 'static,
    {
        let (itx, rx) = channel();
        let tx = Caller::new(spawn_writer(w));
        let mut relay = radio::Relay::new(tx.clone(), radio);
        spawn_reader::<R, Reply, _>(r, frame::MAX_FRAME, move |m| match m {
            Incoming::Msg(Reply::Radio { msg }) => {
                relay.handle(msg);
                true
            }
            m => itx.send(m).is_ok(),
        });
        Client { tx, rx }
    }

    /// Sends a call; returns its id, or `None` if the pipe is closed.
    pub fn send(&mut self, req: Request) -> Option<u64> {
        self.tx.send(req)
    }

    pub fn hello(&mut self, app: &str) -> Option<u64> {
        self.send(Request::Hello {
            version: VERSION,
            app: app.into(),
        })
    }

    /// The next reply or event, without waiting.
    pub fn try_recv(&self) -> Option<Incoming<Reply>> {
        match self.rx.try_recv() {
            Ok(m) => Some(m),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Incoming::End(None)),
        }
    }

    /// The next reply or event, waiting at most `d`.
    pub fn recv_timeout(&self, d: Duration) -> Option<Incoming<Reply>> {
        match self.rx.recv_timeout(d) {
            Ok(m) => Some(m),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => Some(Incoming::End(None)),
        }
    }

    /// Closes the signer's input; the signer quits when it sees that.
    pub fn close(&mut self) {
        self.tx.close();
    }
}

/// A running signer process and its session.
pub struct SignerProcess {
    /// Before the lifeline: its input closes first.
    pub client: Client,
    pid: u32,
    _lifeline: launch::Lifeline,
}

impl SignerProcess {
    /// The session with a signer the launcher started; sends hello. `radio`
    /// has the program that uses Bluetooth started ([`radio::begin`]), each
    /// time the signer needs it.
    pub fn new(
        started: launch::Started,
        app: &str,
        radio: impl FnMut(Option<&str>) -> io::Result<radio::Started> + Send + 'static,
    ) -> SignerProcess {
        let launch::Started {
            pid,
            pipes,
            lifeline,
        } = started;
        let mut client = Client::with_radio(pipes.stdout, pipes.stdin, radio);
        client.hello(app);
        SignerProcess {
            client,
            pid,
            _lifeline: lifeline,
        }
    }

    /// The signer's process id.
    pub fn pid(&self) -> u32 {
        self.pid
    }
}

impl Drop for SignerProcess {
    /// Closes the signer's input, at which it quits; if it does not, the
    /// launcher ends it, as it is let go of here too.
    fn drop(&mut self) {
        self.client.close();
    }
}

#[cfg(test)]
mod tests;
