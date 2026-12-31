//! Gallium wallet core: keys, addresses, compartments, wallet state,
//! transaction building and signing. No I/O and no GUI.

pub mod backup;
pub mod builder;
pub mod bump;
pub mod checks;
pub mod custody;
pub mod device;
pub mod electrum;
pub mod events;
pub mod keys;
pub mod message;
pub mod multisig;
pub mod news;
pub mod path;
pub mod persist;
pub mod policy;
pub mod restore;
pub mod secrets;
pub mod sign;
pub mod sweep;
pub mod types;
pub mod uri;
pub mod verify;
pub mod wallet;
pub mod watch;

pub use bitcoin;

#[cfg(test)]
mod tests;
