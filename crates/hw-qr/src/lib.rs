//! Hardware wallets that talk only through QR codes (air-gapped).
//!
//! [`ur`] is the format they share (BC-UR); a [`Profile`] is what differs
//! per device: its name and the steps to take on it. The signer does the
//! rest the same way for each: it shows codes on its screen and reads the
//! device's with the camera.

pub mod ur;

/// One QR device: what the signer tells the user to do on it.
#[derive(Debug)]
pub struct Profile {
    /// Kept in the wallet file (see `gallium_core::types::DEVICES`).
    pub id: &'static str,
    pub name: &'static str,
    /// The device's menu steps to show its account export.
    pub export: &'static str,
    /// The device's menu steps to sign a transaction it is shown.
    pub sign: &'static str,
    /// The device's menu steps to show its multisig (BIP48) key.
    pub multisig_export: &'static str,
    /// What the device does with a multisig setup it is shown.
    pub multisig_import: &'static str,
}

pub const PASSPORT: Profile = Profile {
    id: "passport",
    name: "Passport",
    // Envoy's export holds two accounts (bip84, bip86) and fits in about
    // a quarter of the codes of Sparrow's six (multisig included).
    export: "Manage Account\n→ Connect Wallet → Envoy\n(or Sparrow → Single-sig\n→ QR Code).",
    sign: "Sign with QR Code.",
    // `flows/connect_wallet_flow.py`: after the key, Passport asks for the
    // setup at once (Sparrow, Nunchuk and Keeper alike).
    multisig_export: "Manage Account\n→ Connect Wallet → Sparrow\n→ Multisig → QR Code.",
    // Or later, on its own: Settings → Bitcoin → Multisig → Import from
    // QR (`menus.py`, `ImportMultisigWalletFromQRFlow`; UR codes only).
    multisig_import: "scan it where Connect\nWallet asks, or Settings\n→ Bitcoin → Multisig\n→ Import from QR.",
};

pub const PROFILES: &[&Profile] = &[&PASSPORT];

/// The QR device with this id.
pub fn profile(id: &str) -> Option<&'static Profile> {
    PROFILES.iter().copied().find(|p| p.id == id)
}
