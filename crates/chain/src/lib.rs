//! Chain backends. The wallet only sees `ChainEvent`s, so the GUI works the
//! same against the simulated demo chain and (milestone 2) Electrum servers.

use bitcoin::{ScriptBuf, Transaction, Txid};
use gallium_core::events::{ChainEvent, FeeEstimates, TxStatus};

pub mod certs;
pub mod demo;
pub mod electrum;
pub mod https;
pub mod multi;
pub mod net;
pub mod spv;

pub trait ChainSource {
    /// Shown in the status bar, e.g. "demo chain" or "enas.galaxy:50001".
    fn description(&self) -> String;
    /// The scripts whose history the wallet needs.
    fn watch(&mut self, scripts: &[ScriptBuf]);
    /// Events since the last call. Must not block.
    fn poll(&mut self) -> Vec<ChainEvent>;
    fn broadcast(&mut self, tx: &Transaction) -> Result<Txid, String>;
    fn fee_estimates(&self) -> FeeEstimates;
    /// Transactions the wallet already has (from its file), given before
    /// the first `watch`: a client may skip fetching and reporting them
    /// again, and reports only what changed.
    fn resume(&mut self, _known: Vec<(Transaction, TxStatus)>) {}
    /// Decoy addresses in use, by index (see `multi`): the app may cache
    /// them so the next session subscribes them at once.
    fn decoys(&self) -> Vec<(u64, ScriptBuf)> {
        Vec::new()
    }
    /// Whether the backend currently reaches its chain.
    fn connected(&self) -> bool {
        true
    }
}
