//! BIP21 payment links: `bitcoin:<address>?amount=<BTC>&label=..&message=..`.

use std::str::FromStr;

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Amount, Denomination};

#[derive(Clone, Debug, PartialEq)]
pub struct PaymentUri {
    pub address: Address<NetworkUnchecked>,
    pub amount: Option<Amount>,
    pub label: Option<String>,
    pub message: Option<String>,
    /// BOLT11 invoice offered as an alternative (unified QR); not used yet.
    pub lightning: Option<String>,
}

#[derive(Debug, PartialEq, thiserror::Error)]
pub enum UriError {
    #[error("not a bitcoin: link")]
    Scheme,
    #[error("invalid address in link: {0}")]
    Address(String),
    #[error("invalid amount in link: {0}")]
    Amount(String),
    #[error("parameter \"{0}\" appears twice")]
    Duplicate(String),
    #[error("the link requires \"{0}\", which this wallet does not support")]
    Required(String),
    #[error("invalid %-encoding in link")]
    Encoding,
}

pub fn is_uri(s: &str) -> bool {
    s.trim()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("bitcoin:"))
}

fn percent_decode(s: &str) -> Result<String, UriError> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = s.get(i + 1..i + 3).ok_or(UriError::Encoding)?;
                out.push(u8::from_str_radix(h, 16).map_err(|_| UriError::Encoding)?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| UriError::Encoding)
}

pub fn parse(s: &str) -> Result<PaymentUri, UriError> {
    let s = s.trim();
    if !is_uri(s) {
        return Err(UriError::Scheme);
    }
    let rest = &s[8..];
    let (addr, query) = rest.split_once('?').unwrap_or((rest, ""));
    let address = Address::from_str(addr).map_err(|e| UriError::Address(e.to_string()))?;
    let mut uri = PaymentUri {
        address,
        amount: None,
        label: None,
        message: None,
        lightning: None,
    };
    let mut seen = std::collections::HashSet::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = k.to_ascii_lowercase();
        if !seen.insert(key.clone()) {
            return Err(UriError::Duplicate(key));
        }
        let v = percent_decode(v)?;
        match key.as_str() {
            "amount" => {
                let a = Amount::from_str_in(&v, Denomination::Bitcoin)
                    .map_err(|e| UriError::Amount(e.to_string()))?;
                uri.amount = Some(a);
            }
            "label" => uri.label = Some(v),
            "message" => uri.message = Some(v),
            "lightning" => uri.lightning = Some(v),
            k if k.starts_with("req-") => return Err(UriError::Required(k[4..].to_string())),
            _ => {} // Unknown optional parameters are ignored (BIP21).
        }
    }
    Ok(uri)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip21() {
        let u = parse("BITCOIN:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq?amount=0.0015&label=Rent%20Dec&message=Thanks+a+lot&foo=bar").unwrap();
        assert_eq!(u.amount, Some(Amount::from_sat(150_000)));
        assert_eq!(u.label.as_deref(), Some("Rent Dec"));
        assert_eq!(u.message.as_deref(), Some("Thanks a lot"));
        assert!(
            parse("bitcoin:1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2")
                .unwrap()
                .amount
                .is_none()
        );
        assert_eq!(
            parse("bitcoin:1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2?req-somethingnew=1"),
            Err(UriError::Required("somethingnew".into()))
        );
        assert!(parse("bitcoin:1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2?amount=1,5").is_err());
        assert!(parse("bitcoin:1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2?amount=1&amount=2").is_err());
    }
}
