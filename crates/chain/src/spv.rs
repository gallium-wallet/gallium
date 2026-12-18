//! Checking a server's claims against proof of work (SPV).
//!
//! The app carries, per network, a checkpoint: the block hash of every
//! 2016th block up to a recent height C, and the full header at C. Both are
//! made by `examples/spv_checkpoint.rs`, which downloads every header from
//! genesis and checks the whole chain (links, proof of work, difficulty
//! adjustments, timestamps) before writing them.
//!
//! - Blocks after C: the server's headers must extend the header at C under
//!   the consensus rules ([`HeaderChain`]); faking one means mining it.
//! - Blocks before C: the headers from the block up to the next listed hash
//!   must link to it ([`link_to_anchor`]).
//! - A transaction is confirmed in a block when its merkle branch leads to
//!   that block's merkle root ([`merkle_root`]).
//!
//! What this cannot show: that a server told us about every transaction
//! (there is no proof of absence), or that its chain is the longest one.

use std::sync::OnceLock;

use bitcoin::block::Header;
use bitcoin::consensus::deserialize;
use bitcoin::hashes::{Hash, sha256d};
use bitcoin::{BlockHash, CompactTarget, Network, Target, Transaction, Txid};
use illidium_core::types::Chain;

/// Blocks between difficulty adjustments (and between listed hashes).
pub const INTERVAL: u32 = 2016;
/// Headers whose median timestamp a new one must exceed.
const MTP_SPAN: usize = 11;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpvError {
    #[error("header {0} does not follow the previous one")]
    Unlinked(u32),
    #[error("header {0} has the wrong difficulty")]
    Difficulty(u32),
    #[error("header {0} does not meet its proof of work")]
    Pow(u32),
    #[error("header {0} is timestamped before the median of the 11 before it")]
    Time(u32),
    #[error("headers up to {0} do not lead to the known block there")]
    Anchor(u32),
    #[error("malformed header data")]
    Malformed,
}

/// Block hashes at every multiple of [`INTERVAL`] up to `height`, and the
/// header at `height` (itself such a multiple).
pub struct Checkpoint {
    pub height: u32,
    pub header: Header,
    /// `anchors[k]` is the hash of block `k * INTERVAL`.
    pub anchors: Vec<BlockHash>,
}

impl Checkpoint {
    /// The file format written by `spv_checkpoint`: height (u32 LE), the
    /// 80-byte header at that height, then one 32-byte hash per interval.
    pub fn decode(b: &[u8]) -> Result<Checkpoint, SpvError> {
        if b.len() < 84 {
            return Err(SpvError::Malformed);
        }
        let height = u32::from_le_bytes(b[0..4].try_into().expect("4 bytes"));
        let header: Header = deserialize(&b[4..84]).map_err(|_| SpvError::Malformed)?;
        let rest = &b[84..];
        if !height.is_multiple_of(INTERVAL)
            || !rest.len().is_multiple_of(32)
            || rest.len() / 32 != (height / INTERVAL) as usize + 1
        {
            return Err(SpvError::Malformed);
        }
        let anchors: Vec<BlockHash> = rest
            .chunks(32)
            .map(|c| BlockHash::from_byte_array(c.try_into().expect("32 bytes")))
            .collect();
        if anchors.last() != Some(&header.block_hash()) {
            return Err(SpvError::Malformed);
        }
        Ok(Checkpoint {
            height,
            header,
            anchors,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.height.to_le_bytes().to_vec();
        out.extend_from_slice(&bitcoin::consensus::serialize(&self.header));
        for a in &self.anchors {
            out.extend_from_slice(a.as_byte_array());
        }
        out
    }

    /// The listed hash at `height`, if it is a multiple of the interval.
    pub fn anchor(&self, height: u32) -> Option<BlockHash> {
        if !height.is_multiple_of(INTERVAL) {
            return None;
        }
        self.anchors.get((height / INTERVAL) as usize).copied()
    }
}

/// The checkpoint shipped for `chain`; None where there is none yet (there,
/// confirmations are the server's word).
pub fn checkpoint(chain: Chain) -> Option<&'static Checkpoint> {
    static MAINNET: OnceLock<Checkpoint> = OnceLock::new();
    match chain {
        Chain::Mainnet => Some(MAINNET.get_or_init(|| {
            Checkpoint::decode(include_bytes!("checkpoints/mainnet.bin"))
                .expect("shipped checkpoint")
        })),
        _ => None,
    }
}

/// Headers from a trusted starting header (at a multiple of [`INTERVAL`])
/// to the tip, each checked against the consensus rules.
#[derive(Clone)]
pub struct HeaderChain {
    network: Network,
    start: u32,
    headers: Vec<Header>,
    hashes: Vec<BlockHash>,
}

impl HeaderChain {
    /// Starts from a trusted header at a difficulty adjustment.
    pub fn new(network: Network, start: u32, header: Header) -> Self {
        assert!(
            start.is_multiple_of(INTERVAL),
            "start at a difficulty adjustment"
        );
        HeaderChain {
            network,
            start,
            hashes: vec![header.block_hash()],
            headers: vec![header],
        }
    }

    pub fn start(&self) -> u32 {
        self.start
    }

    pub fn tip_height(&self) -> u32 {
        self.start + self.headers.len() as u32 - 1
    }

    pub fn tip(&self) -> &Header {
        self.headers.last().expect("never empty")
    }

    pub fn get(&self, height: u32) -> Option<&Header> {
        self.headers.get(height.checked_sub(self.start)? as usize)
    }

    pub fn hash(&self, height: u32) -> Option<BlockHash> {
        self.hashes
            .get(height.checked_sub(self.start)? as usize)
            .copied()
    }

    /// Drops the headers above `height` (never the starting one).
    pub fn truncate(&mut self, height: u32) {
        let keep = (height.max(self.start) - self.start) as usize + 1;
        self.headers.truncate(keep);
        self.hashes.truncate(keep);
    }

    /// Forgets the headers before the last difficulty adjustment at or
    /// below `height`, keeping what the rules need: for a long download.
    pub fn forget_before(&mut self, height: u32) {
        let keep_from = (height - height % INTERVAL).saturating_sub(MTP_SPAN as u32 - 1);
        if keep_from <= self.start || height > self.tip_height() {
            return;
        }
        let drop = (keep_from - self.start) as usize;
        self.headers.drain(..drop);
        self.hashes.drain(..drop);
        self.start = keep_from;
    }

    /// The difficulty the header at `tip + 1` must have.
    fn required_bits(&self) -> CompactTarget {
        let next = self.tip_height() + 1;
        let tip = self.tip();
        if !next.is_multiple_of(INTERVAL) {
            return tip.bits;
        }
        let first = self
            .get(next - INTERVAL)
            .expect("the chain starts at an adjustment");
        let timespan = (tip.time as u64).saturating_sub(first.time as u64);
        CompactTarget::from_next_work_required(tip.bits, timespan, self.network)
    }

    /// Median timestamp of the last 11 headers; None until there are 11
    /// (just after the starting header, the rule is not checked).
    fn median_time_past(&self) -> Option<u32> {
        if self.headers.len() < MTP_SPAN {
            return None;
        }
        let mut t: Vec<u32> = self
            .headers
            .iter()
            .rev()
            .take(MTP_SPAN)
            .map(|h| h.time)
            .collect();
        t.sort_unstable();
        Some(t[MTP_SPAN / 2])
    }

    /// Appends `headers` (all or nothing). [`SpvError::Unlinked`] at the
    /// first one means the server's chain forked below our tip.
    pub fn extend(&mut self, headers: &[Header]) -> Result<(), SpvError> {
        let mut c = self.clone();
        for h in headers {
            let height = c.tip_height() + 1;
            if h.prev_blockhash != *c.hashes.last().expect("never empty") {
                return Err(SpvError::Unlinked(height));
            }
            let bits = c.required_bits();
            if h.bits != bits {
                return Err(SpvError::Difficulty(height));
            }
            let hash = h
                .validate_pow(Target::from_compact(bits))
                .map_err(|_| SpvError::Pow(height))?;
            if c.median_time_past().is_some_and(|m| h.time <= m) {
                return Err(SpvError::Time(height));
            }
            c.headers.push(*h);
            c.hashes.push(hash);
        }
        *self = c;
        Ok(())
    }

    /// Every hash from the start, for building a checkpoint.
    pub fn hashes(&self) -> &[BlockHash] {
        &self.hashes
    }
}

/// Parses concatenated 80-byte headers (as `blockchain.block.headers`
/// returns them, hex-decoded).
pub fn parse_headers(b: &[u8]) -> Result<Vec<Header>, SpvError> {
    if !b.len().is_multiple_of(80) {
        return Err(SpvError::Malformed);
    }
    b.chunks(80)
        .map(|c| deserialize(c).map_err(|_| SpvError::Malformed))
        .collect()
}

/// Checks headers `from..=from + headers.len() - 1` against the checkpoint:
/// they must link one to the next, and the last must be a listed block.
/// The caller asks for headers up to the next multiple of [`INTERVAL`].
pub fn link_to_anchor(cp: &Checkpoint, from: u32, headers: &[Header]) -> Result<(), SpvError> {
    let Some(last) = headers.len().checked_sub(1) else {
        return Err(SpvError::Malformed);
    };
    let end = from + last as u32;
    let Some(anchor) = cp.anchor(end) else {
        return Err(SpvError::Anchor(end));
    };
    for (i, w) in headers.windows(2).enumerate() {
        if w[1].prev_blockhash != w[0].block_hash() {
            return Err(SpvError::Unlinked(from + i as u32 + 1));
        }
    }
    if headers[last].block_hash() != anchor {
        return Err(SpvError::Anchor(end));
    }
    Ok(())
}

/// The first multiple of [`INTERVAL`] at or above `height`.
pub fn next_anchor(height: u32) -> u32 {
    height.div_ceil(INTERVAL) * INTERVAL
}

/// The merkle root a branch leads to from `txid` at position `pos`
/// (branch hashes as the Electrum protocol gives them: display order hex).
pub fn merkle_root(txid: Txid, branch: &[sha256d::Hash], pos: u32) -> Option<sha256d::Hash> {
    if branch.len() < 32 && pos >> branch.len() != 0 {
        return None;
    }
    let mut h = txid.to_raw_hash();
    let mut pos = pos;
    for b in branch {
        let mut buf = [0u8; 64];
        if pos & 1 == 1 {
            buf[..32].copy_from_slice(b.as_byte_array());
            buf[32..].copy_from_slice(h.as_byte_array());
        } else {
            buf[..32].copy_from_slice(h.as_byte_array());
            buf[32..].copy_from_slice(b.as_byte_array());
        }
        h = sha256d::Hash::hash(&buf);
        pos >>= 1;
    }
    Some(h)
}

/// Whether `tx` is in the block with `header`, by its merkle branch.
/// Transactions of 64 bytes (without witness) are refused: they can pass
/// for an inner node of the tree.
pub fn tx_in_block(tx: &Transaction, header: &Header, branch: &[sha256d::Hash], pos: u32) -> bool {
    tx.base_size() != 64
        && merkle_root(tx.compute_txid(), branch, pos)
            .is_some_and(|r| r == header.merkle_root.to_raw_hash())
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use bitcoin::hex::FromHex;

    use super::*;

    fn header(hex: &str) -> Header {
        deserialize(&Vec::<u8>::from_hex(hex).unwrap()).unwrap()
    }

    const BLOCK1: &str = "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299";

    fn genesis() -> HeaderChain {
        let g = bitcoin::constants::genesis_block(Network::Bitcoin).header;
        HeaderChain::new(Network::Bitcoin, 0, g)
    }

    #[test]
    fn headers_extend_by_the_rules() {
        let mut c = genesis();
        c.extend(&[header(BLOCK1)]).unwrap();
        assert_eq!(c.tip_height(), 1);
        assert_eq!(
            c.hash(1).unwrap().to_string(),
            "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048"
        );

        // A changed nonce no longer meets the proof of work.
        let mut bad = header(BLOCK1);
        bad.nonce += 1;
        assert_eq!(genesis().extend(&[bad]), Err(SpvError::Pow(1)));
        // An easier target is the wrong difficulty.
        let mut easy = header(BLOCK1);
        easy.bits = CompactTarget::from_consensus(0x207fffff);
        assert_eq!(genesis().extend(&[easy]), Err(SpvError::Difficulty(1)));
        // Not on top of our tip.
        assert_eq!(c.extend(&[header(BLOCK1)]), Err(SpvError::Unlinked(2)));
        // All or nothing.
        let mut d = genesis();
        assert!(d.extend(&[header(BLOCK1), header(BLOCK1)]).is_err());
        assert_eq!(d.tip_height(), 0);
    }

    #[test]
    fn merkle_branch_of_block_170() {
        // Block 170: the first payment (coinbase, then Satoshi → Hal).
        let coinbase = sha256d::Hash::from_str(
            "b1fea52486ce0c62bb442b530a3f0132b826c74e473d1f2c220bfa78111c5082",
        )
        .unwrap();
        let txid =
            Txid::from_str("f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16")
                .unwrap();
        let root = sha256d::Hash::from_str(
            "7dac2c5666815c17a3b36427de37bb9d2e2c5ccec3f8633eb91a4205cb4c10ff",
        )
        .unwrap();
        assert_eq!(merkle_root(txid, &[coinbase], 1), Some(root));
        assert_ne!(merkle_root(txid, &[coinbase], 0), Some(root));
        assert_eq!(merkle_root(txid, &[coinbase], 2), None);
    }

    #[test]
    fn checkpoint_round_trip_and_anchors() {
        let g = bitcoin::constants::genesis_block(Network::Bitcoin).header;
        let cp = Checkpoint {
            height: 0,
            header: g,
            anchors: vec![g.block_hash()],
        };
        let d = Checkpoint::decode(&cp.encode()).unwrap();
        assert_eq!(d.anchor(0), Some(g.block_hash()));
        assert_eq!(d.anchor(1), None);
        assert_eq!(next_anchor(0), 0);
        assert_eq!(next_anchor(1), 2016);
        assert_eq!(next_anchor(2016), 2016);
        // Headers linking back from a listed block.
        let b1 = header(BLOCK1);
        let cp1 = Checkpoint {
            height: 0,
            header: g,
            anchors: vec![g.block_hash()],
        };
        assert!(link_to_anchor(&cp1, 0, &[g]).is_ok());
        assert_eq!(link_to_anchor(&cp1, 0, &[g, b1]), Err(SpvError::Anchor(1)));
    }

    #[test]
    fn shipped_mainnet_checkpoint() {
        let cp = checkpoint(Chain::Mainnet).unwrap();
        assert!(cp.height > 900_000);
        assert_eq!(
            cp.anchor(0).unwrap(),
            bitcoin::constants::genesis_block(Network::Bitcoin).block_hash()
        );
        assert_eq!(cp.anchor(cp.height), Some(cp.header.block_hash()));
    }
}
