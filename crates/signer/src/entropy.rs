//! Randomness for a new seed, from the user and from the computer.
//!
//! The user moves the mouse over the screen's pad and types random keys
//! (on the computer's keyboard or on the signer's own). Every event —
//! what it was, where, and when, to the nanosecond — goes into a SHA-256
//! pool, credited or not. The seed's entropy is
//!
//! ```text
//! SHA-256("gallium/seed-entropy/v1" ‖ 32 bytes from the OS ‖ pool)
//! ```
//!
//! cut to 16 bytes (12 words) or 32 (24 words). That is as random as the
//! better of the two sources: a weak or broken OS generator is covered by
//! the user's input, and the user's input can never make the OS one
//! weaker (it is hashed in, not used instead).
//!
//! Progress only counts events that carry something new: a mouse sample
//! some pixels away from the last counted one and a few milliseconds
//! later, a key different from the one before.

use std::time::Instant;

use bitcoin::hashes::{Hash, HashEngine, sha256};
use zeroize::Zeroizing;

/// Mouse samples counted before the mouse part is full.
pub const MOUSE_GOAL: u32 = 200;
/// Keys counted before the keyboard part is full.
pub const KEY_GOAL: u32 = 40;

const TAG: &[u8] = b"gallium/seed-entropy/v1";
/// A sample closer than this to the last counted one is not counted.
const MIN_MOVE: f32 = 3.0;
const MIN_GAP_MS: u128 = 8;

pub struct Pool {
    engine: sha256::HashEngine,
    start: Instant,
    mouse: u32,
    keys: u32,
    last_pos: Option<(f32, f32, Instant)>,
    last_key: Option<Zeroizing<String>>,
}

impl Default for Pool {
    fn default() -> Self {
        Pool::new()
    }
}

impl Pool {
    pub fn new() -> Pool {
        let mut engine = sha256::Hash::engine();
        engine.input(TAG);
        Pool {
            engine,
            start: Instant::now(),
            mouse: 0,
            keys: 0,
            last_pos: None,
            last_key: None,
        }
    }

    fn stamp(&mut self, kind: u8) -> Instant {
        let now = Instant::now();
        self.engine.input(&[kind]);
        self.engine
            .input(&now.duration_since(self.start).as_nanos().to_le_bytes());
        now
    }

    /// The pointer is at (`x`, `y`) on the pad. Returns whether it counted.
    pub fn mouse(&mut self, x: f32, y: f32) -> bool {
        let now = self.stamp(b'm');
        self.engine.input(&x.to_le_bytes());
        self.engine.input(&y.to_le_bytes());
        let counts = match self.last_pos {
            None => true,
            Some((lx, ly, t)) => {
                ((x - lx).abs() >= MIN_MOVE || (y - ly).abs() >= MIN_MOVE)
                    && now.duration_since(t).as_millis() >= MIN_GAP_MS
            }
        };
        if counts {
            self.last_pos = Some((x, y, now));
            self.mouse = self.mouse.saturating_add(1);
        }
        counts
    }

    /// A key was typed (its text). Returns whether it counted.
    pub fn key(&mut self, text: &str) -> bool {
        self.stamp(b'k');
        self.engine.input(&(text.len() as u32).to_le_bytes());
        self.engine.input(text.as_bytes());
        let counts = !text.is_empty() && self.last_key.as_deref().map(String::as_str) != Some(text);
        if counts {
            self.last_key = Some(Zeroizing::new(text.to_string()));
            self.keys = self.keys.saturating_add(1);
        }
        counts
    }

    /// How full the mouse and keyboard parts are, 0 to 1 each.
    pub fn progress(&self) -> (f32, f32) {
        (
            (self.mouse as f32 / MOUSE_GOAL as f32).min(1.0),
            (self.keys as f32 / KEY_GOAL as f32).min(1.0),
        )
    }

    pub fn done(&self) -> bool {
        self.mouse >= MOUSE_GOAL && self.keys >= KEY_GOAL
    }

    /// `bytes` (16 or 32) of seed entropy: the pool mixed with the OS's
    /// randomness (see the module docs).
    pub fn entropy(mut self, bytes: usize) -> Result<Zeroizing<Vec<u8>>, String> {
        if !(16..=32).contains(&bytes) || !bytes.is_multiple_of(4) {
            return Err(format!("{bytes} bytes of entropy: want 16 to 32"));
        }
        self.stamp(b'e');
        let pool = sha256::Hash::from_engine(self.engine);
        let mut os = Zeroizing::new([0u8; 32]);
        getrandom::fill(os.as_mut()).map_err(|e| format!("no randomness from the system: {e}"))?;
        let mut mix = sha256::Hash::engine();
        mix.input(TAG);
        mix.input(os.as_ref());
        mix.input(pool.as_byte_array());
        let out = sha256::Hash::from_engine(mix).to_byte_array();
        Ok(Zeroizing::new(out[..bytes].to_vec()))
    }
}

/// Random bytes on demand from a 32-byte `key` (from
/// [`Pool::entropy`]): SHA-256(key ‖ counter) blocks, for makers that
/// may draw more than once (Electrum's new seeds).
pub fn stream(key: Zeroizing<Vec<u8>>) -> impl FnMut(&mut [u8]) {
    let mut counter = 0u64;
    let mut block = Zeroizing::new([0u8; 32]);
    let mut left = 0usize;
    move |out: &mut [u8]| {
        for b in out.iter_mut() {
            if left == 0 {
                let mut e = sha256::Hash::engine();
                e.input(&key);
                e.input(&counter.to_be_bytes());
                *block = sha256::Hash::from_engine(e).to_byte_array();
                counter += 1;
                left = 32;
            }
            *b = block[32 - left];
            left -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_is_keyed_and_continues() {
        let mut a = stream(Zeroizing::new(vec![1u8; 32]));
        let mut b = stream(Zeroizing::new(vec![2u8; 32]));
        let (mut x, mut y, mut z) = ([0u8; 40], [0u8; 40], [0u8; 40]);
        a(&mut x);
        a(&mut y);
        b(&mut z);
        assert_ne!(x, y);
        assert_ne!(x, z);
        let mut whole = [0u8; 80];
        stream(Zeroizing::new(vec![1u8; 32]))(&mut whole);
        assert_eq!(&whole[..40], &x);
        assert_eq!(&whole[40..], &y);
    }

    fn fill(p: &mut Pool) {
        for i in 0..MOUSE_GOAL {
            // Far enough apart; the time gap is waived for the test by
            // moving far each step (the first sample always counts).
            p.last_pos = p
                .last_pos
                .map(|(x, y, t)| (x, y, t - std::time::Duration::from_millis(20)));
            assert!(p.mouse(i as f32 * 5.0, 0.0));
        }
        for i in 0..KEY_GOAL {
            assert!(p.key(&format!("{}", (b'a' + (i % 26) as u8) as char)));
        }
    }

    #[test]
    fn counts_only_new_events() {
        let mut p = Pool::new();
        assert!(p.mouse(10.0, 10.0));
        // Too close and too soon.
        assert!(!p.mouse(11.0, 10.0));
        assert!(p.key("a"));
        assert!(!p.key("a"));
        assert!(p.key("b"));
        assert!(!p.key(""));
        assert_eq!(p.progress().1, 2.0 / KEY_GOAL as f32);
        assert!(!p.done());
    }

    #[test]
    fn full_pool_gives_entropy_mixed_with_the_system() {
        let mut a = Pool::new();
        fill(&mut a);
        assert!(a.done());
        assert_eq!(a.progress(), (1.0, 1.0));
        let e1 = a.entropy(16).unwrap();
        assert_eq!(e1.len(), 16);
        let mut b = Pool::new();
        fill(&mut b);
        let e2 = b.entropy(32).unwrap();
        assert_eq!(e2.len(), 32);
        assert_ne!(&e1[..], &e2[..16]);
        assert!(Pool::new().entropy(15).is_err());
        bip39::Mnemonic::from_entropy(&e2).unwrap();
    }
}
