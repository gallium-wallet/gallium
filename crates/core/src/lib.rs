//! Illidium wallet core: keys, addresses, compartments, wallet state,
//! transaction building and signing. No I/O and no GUI.

pub mod builder;
pub mod events;
pub mod keys;
pub mod message;
pub mod sign;
pub mod types;
pub mod uri;
pub mod verify;
pub mod wallet;

pub use bitcoin;

#[cfg(test)]
mod tests;
