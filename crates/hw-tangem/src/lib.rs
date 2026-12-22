//! Tangem Wallet cards and rings on a PC/SC reader, firmware before COS 8:
//! the card protocol ([`card`]: reading the card and its wallets, keys
//! derived on the card, signing digests, the card proving its own key)
//! and its session encryption ([`crypto`]). The wallet driver follows
//! once this has been run on a real card. Our own code from Tangem's
//! open-source SDK, no vendor library.

pub mod card;
pub mod crypto;
#[cfg(test)]
mod mock;
pub mod tlv;
