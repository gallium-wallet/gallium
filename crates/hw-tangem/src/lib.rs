//! Tangem Wallet cards and rings on a PC/SC reader. So far: telling a
//! Tangem card from others and reading what it is (`gallium-signer
//! --nfc`); the wallet driver follows once the cards' firmware is known.
//! Our own code from Tangem's open-source SDK, no vendor library.

pub mod card;
pub mod tlv;
