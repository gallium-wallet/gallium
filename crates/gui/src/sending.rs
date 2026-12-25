//! Sending a signed transaction, as often as the user wants: through the
//! server it went to last, or another one if they choose it.

use bitcoin::{Transaction, Txid};
use gallium_chain::ChainSource;

/// How often it was tried is up to the user; what is kept is where.
#[derive(Clone, Debug, Default)]
pub struct Sending {
    /// The server tried last, in [`ChainSource::servers`].
    server: usize,
    /// A server was sent it and never answered: it may have passed it on.
    unsure: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Failed {
    pub text: String,
    /// The server to offer next (empty: there is no other).
    pub other: String,
    /// It may have gone out all the same.
    pub unsure: bool,
}

impl Sending {
    /// Whether it may have gone out though no server said so.
    pub fn unsure(&self) -> bool {
        self.unsure
    }

    /// Sends `tx`; with `other`, through the server offered last time.
    pub fn send(
        &mut self,
        client: &mut dyn ChainSource,
        tx: &Transaction,
        other: bool,
    ) -> Result<Txid, Failed> {
        let names = client.servers(tx);
        let n = names.len().max(1);
        self.server = (self.server + usize::from(other)) % n;
        let e = match client.broadcast(tx, self.server) {
            Ok(txid) => return Ok(txid),
            Err(e) => e,
        };
        self.unsure |= gallium_chain::unanswered(&e);
        let on = match names.get(self.server) {
            Some(name) => format!(" ({name})"),
            None => String::new(),
        };
        let mut text = format!("Broadcast failed{on}: {e}.");
        if self.unsure {
            text += " A server that does not answer may have sent the payment all the same. Trying again is safe: this same payment can only go through once. A new payment could go out as well as this one.";
        }
        if names.len() == 1 {
            text += " For a different server, turn one on in Settings.";
        }
        let other = match names.len() {
            0 | 1 => String::new(),
            n => names[(self.server + 1) % n].clone(),
        };
        Err(Failed {
            text,
            other,
            unsure: self.unsure,
        })
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::ScriptBuf;
    use gallium_core::events::{ChainEvent, FeeEstimates};

    use super::*;

    /// Servers and what each says (none: takes it).
    struct Servers(Vec<(&'static str, Option<&'static str>)>, Vec<usize>);

    impl ChainSource for Servers {
        fn description(&self) -> String {
            String::new()
        }
        fn watch(&mut self, _: &[ScriptBuf]) {}
        fn poll(&mut self) -> Vec<ChainEvent> {
            Vec::new()
        }
        fn servers(&self, _: &Transaction) -> Vec<String> {
            self.0.iter().map(|(n, _)| n.to_string()).collect()
        }
        fn broadcast(&mut self, tx: &Transaction, server: usize) -> Result<Txid, String> {
            self.1.push(server);
            match self.0[server].1 {
                Some(e) => Err(e.into()),
                None => Ok(tx.compute_txid()),
            }
        }
        fn fee_estimates(&self) -> FeeEstimates {
            unreachable!()
        }
    }

    fn tx() -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        }
    }

    /// The same server until another is chosen, round and round.
    #[test]
    fn retried_where_the_user_says() {
        let mut c = Servers(
            vec![
                ("a", Some("refused")),
                ("b", Some("no answer from the server")),
                ("c", None),
            ],
            vec![],
        );
        let mut s = Sending::default();
        let sure = |f: &Failed| {
            assert_eq!(f.unsure, f.text.contains("may have sent"));
            !f.unsure
        };
        let f = s.send(&mut c, &tx(), false).unwrap_err();
        assert_eq!(
            (f.text.as_str(), f.other.as_str()),
            ("Broadcast failed (a): refused.", "b")
        );
        assert!(sure(&s.send(&mut c, &tx(), false).unwrap_err()));
        let f = s.send(&mut c, &tx(), true).unwrap_err();
        assert!(!sure(&f) && f.other == "c", "{f:?}");
        // Once unsure, always: another's refusal does not undo it.
        c.0[1].1 = Some("refused");
        assert!(!sure(&s.send(&mut c, &tx(), false).unwrap_err()));
        assert_eq!(s.send(&mut c, &tx(), true), Ok(tx().compute_txid()));
        c.0[2].1 = Some("refused");
        assert_eq!(s.send(&mut c, &tx(), false).unwrap_err().other, "a");
        assert_eq!(c.1, [0, 0, 1, 1, 2, 2]);
        // One server: no other to offer, but where to find one.
        let mut c = Servers(vec![("a", Some("refused"))], vec![]);
        let f = Sending::default().send(&mut c, &tx(), true).unwrap_err();
        assert!(f.other.is_empty() && f.text.contains("Settings"));
        assert_eq!(c.1, [0]);
    }
}
