//! What a chain backend tells the wallet. Shared by every `ChainSource`
//! (demo, Electrum), so the wallet does not know which one it talks to.

use bitcoin::{Transaction, Txid};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxStatus {
    Mempool,
    Confirmed { height: u32, time: u64 },
}

impl TxStatus {
    pub fn height(self) -> Option<u32> {
        match self {
            TxStatus::Mempool => None,
            TxStatus::Confirmed { height, .. } => Some(height),
        }
    }
}

#[derive(Clone, Debug)]
pub enum ChainEvent {
    /// New best block.
    Tip { height: u32, time: u64 },
    /// A transaction touching the wallet, with its parent transactions where
    /// the server has them. The wallet takes input values only from parents
    /// whose computed txid matches, so a server cannot lie about amounts.
    Tx {
        tx: Transaction,
        parents: Vec<Transaction>,
        status: TxStatus,
        /// When the transaction was first seen (unix seconds).
        seen: u64,
    },
    /// A known transaction changed status (confirmed, or back to mempool on reorg).
    Status { txid: Txid, status: TxStatus },
    /// A mempool transaction disappeared (replaced or evicted).
    Dropped { txid: Txid },
    /// `server` claimed `txid` confirmed at `height` and sent a merkle
    /// branch that does not lead to the checked header's root: a provably
    /// false claim (an unanswered request is not one). The transaction
    /// stays unconfirmed.
    BadProof {
        txid: Txid,
        height: u32,
        server: String,
    },
}

/// Fee rate estimates in sat/vB.
#[derive(Clone, Copy, Debug)]
pub struct FeeEstimates {
    pub fast: f64,
    pub normal: f64,
    pub slow: f64,
}
