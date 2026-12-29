//! The CBOR the cards speak: requests are maps of short text keys to
//! bytes, numbers, booleans and lists of numbers; replies are maps
//! too, read here into [`Map`] with strict limits (definite lengths, no
//! duplicate keys, shallow, small) before any field is looked at.

use minicbor::data::Type;
use zeroize::Zeroize;

/// A request field's value.
pub enum Arg<'a> {
    Bytes(&'a [u8]),
    Uint(u64),
    Bool(bool),
    /// A key path: a list of unsigned integers.
    Path(&'a [u32]),
}

/// A request: `{"cmd": cmd, …args}`.
pub fn request(cmd: &str, args: &[(&str, Arg)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut e = minicbor::Encoder::new(&mut out);
    // Writing to a Vec cannot fail.
    let _ = e.map(1 + args.len() as u64);
    let _ = e.str("cmd").and_then(|e| e.str(cmd));
    for (k, v) in args {
        let _ = e.str(k);
        let _ = match v {
            Arg::Bytes(b) => e.bytes(b),
            Arg::Uint(n) => e.u64(*n),
            Arg::Bool(b) => e.bool(*b),
            Arg::Path(p) => {
                let _ = e.array(p.len() as u64);
                for c in *p {
                    let _ = e.u32(*c);
                }
                Ok(&mut e)
            }
        };
    }
    out
}

/// A value in a reply.
#[derive(Clone, PartialEq, Eq)]
pub enum Value {
    Uint(u64),
    Neg,
    Bytes(Vec<u8>),
    Text(String),
    Bool(bool),
    Null,
    /// Something we never read (a float, a tagged value, …): the
    /// protocol has clients ignore fields they do not know.
    Other,
    Array(Vec<Value>),
    Map(Vec<(String, Value)>),
}

impl Drop for Value {
    /// Replies carry keys (XOR-masked, but still): wiped when dropped.
    fn drop(&mut self) {
        if let Value::Bytes(b) = self {
            b.zeroize();
        }
    }
}

/// Longest reply read (a short APDU's 256 bytes, with room to spare).
pub const MAX_REPLY: usize = 4096;
const MAX_DEPTH: usize = 3;
const MAX_ITEMS: u64 = 64;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the card's reply is malformed ({0})")]
pub struct Malformed(pub &'static str);

/// A reply map, read whole.
#[derive(Clone)]
pub struct Map(Vec<(String, Value)>);

impl std::fmt::Debug for Map {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Values may hold key material: only the keys.
        f.debug_list()
            .entries(self.0.iter().map(|(k, _)| k))
            .finish()
    }
}

impl Map {
    /// Reads a reply: one map, nothing after it.
    pub fn read(bytes: &[u8]) -> Result<Map, Malformed> {
        if bytes.len() > MAX_REPLY {
            return Err(Malformed("too long"));
        }
        let mut d = minicbor::Decoder::new(bytes);
        let mut v = value(&mut d, 0)?;
        if d.position() != bytes.len() {
            return Err(Malformed("data after the reply"));
        }
        match &mut v {
            Value::Map(m) => Ok(Map(std::mem::take(m))),
            _ => Err(Malformed("not a map")),
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    pub fn bytes(&self, key: &'static str) -> Result<&[u8], Malformed> {
        match self.get(key) {
            Some(Value::Bytes(b)) => Ok(b),
            _ => Err(Malformed(key)),
        }
    }

    /// Exactly `N` bytes.
    pub fn array<const N: usize>(&self, key: &'static str) -> Result<[u8; N], Malformed> {
        self.bytes(key)?.try_into().map_err(|_| Malformed(key))
    }

    pub fn uint(&self, key: &'static str) -> Result<u64, Malformed> {
        match self.get(key) {
            Some(Value::Uint(n)) => Ok(*n),
            _ => Err(Malformed(key)),
        }
    }

    pub fn text(&self, key: &'static str) -> Result<&str, Malformed> {
        match self.get(key) {
            Some(Value::Text(s)) => Ok(s),
            _ => Err(Malformed(key)),
        }
    }

    /// A flag: absent is false.
    pub fn flag(&self, key: &'static str) -> Result<bool, Malformed> {
        match self.get(key) {
            None => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            _ => Err(Malformed(key)),
        }
    }

    /// A list of unsigned 32-bit numbers (a path, a slot pair).
    pub fn numbers(&self, key: &'static str) -> Result<Vec<u32>, Malformed> {
        match self.get(key) {
            Some(Value::Array(a)) => a
                .iter()
                .map(|v| match v {
                    Value::Uint(n) => u32::try_from(*n).map_err(|_| Malformed(key)),
                    _ => Err(Malformed(key)),
                })
                .collect(),
            _ => Err(Malformed(key)),
        }
    }

    /// A list of byte strings (a certificate chain).
    pub fn byte_list(&self, key: &'static str) -> Result<Vec<&[u8]>, Malformed> {
        match self.get(key) {
            Some(Value::Array(a)) => a
                .iter()
                .map(|v| match v {
                    Value::Bytes(b) => Ok(b.as_slice()),
                    _ => Err(Malformed(key)),
                })
                .collect(),
            _ => Err(Malformed(key)),
        }
    }
}

/// Whether an array or map of length `n` (none: indefinite, up to a
/// break) has another item after `i` read; the break is consumed.
fn more(d: &mut minicbor::Decoder, n: Option<u64>, i: u64) -> Result<bool, Malformed> {
    let bad = |_| Malformed("CBOR");
    let more = match n {
        Some(n) => i < n,
        None => {
            if d.datatype().map_err(bad)? == Type::Break {
                d.set_position(d.position() + 1);
                false
            } else {
                true
            }
        }
    };
    if more && i >= MAX_ITEMS {
        return Err(Malformed("too many items"));
    }
    Ok(more)
}

fn value(d: &mut minicbor::Decoder, depth: usize) -> Result<Value, Malformed> {
    let bad = |_| Malformed("CBOR");
    Ok(match d.datatype().map_err(bad)? {
        Type::U8 | Type::U16 | Type::U32 | Type::U64 => Value::Uint(d.u64().map_err(bad)?),
        Type::I8 | Type::I16 | Type::I32 | Type::I64 | Type::Int => {
            d.skip().map_err(bad)?;
            Value::Neg
        }
        Type::Bytes => Value::Bytes(d.bytes().map_err(bad)?.to_vec()),
        Type::String => Value::Text(d.str().map_err(bad)?.to_string()),
        Type::Bool => Value::Bool(d.bool().map_err(bad)?),
        Type::Null => {
            d.null().map_err(bad)?;
            Value::Null
        }
        // Definite or indefinite length (a SATSCARD sends its status as
        // an indefinite map), at most `MAX_ITEMS` either way.
        Type::Array | Type::ArrayIndef if depth < MAX_DEPTH => {
            let n = d.array().map_err(bad)?;
            let mut a = Vec::new();
            while more(d, n, a.len() as u64)? {
                a.push(value(d, depth + 1)?);
            }
            Value::Array(a)
        }
        Type::Map | Type::MapIndef if depth < MAX_DEPTH => {
            let n = d.map().map_err(bad)?;
            let mut m: Vec<(String, Value)> = Vec::new();
            while more(d, n, m.len() as u64)? {
                let k = match d.datatype().map_err(bad)? {
                    Type::String => d.str().map_err(bad)?.to_string(),
                    _ => return Err(Malformed("a key that is not text")),
                };
                if m.iter().any(|(e, _)| *e == k) {
                    return Err(Malformed("a key twice"));
                }
                let v = value(d, depth + 1)?;
                m.push((k, v));
            }
            Value::Map(m)
        }
        Type::Array | Type::Map | Type::ArrayIndef | Type::MapIndef => {
            return Err(Malformed("nested too deep"));
        }
        Type::Undefined | Type::Simple | Type::F16 | Type::F32 | Type::F64 => {
            d.skip().map_err(bad)?;
            Value::Other
        }
        // A tagged value: the tag is dropped, what it tags still read
        // (and counted in the depth).
        Type::Tag if depth < MAX_DEPTH => {
            d.tag().map_err(bad)?;
            value(d, depth + 1)?;
            Value::Other
        }
        Type::Tag => return Err(Malformed("nested too deep")),
        // Byte and text strings in chunks: joined.
        Type::BytesIndef => {
            let mut b = Vec::new();
            for chunk in d.bytes_iter().map_err(bad)? {
                b.extend_from_slice(chunk.map_err(bad)?);
            }
            Value::Bytes(b)
        }
        Type::StringIndef => {
            let mut t = String::new();
            for chunk in d.str_iter().map_err(bad)? {
                t.push_str(chunk.map_err(bad)?);
            }
            Value::Text(t)
        }
        Type::Break => return Err(Malformed("a stray break")),
        Type::Unknown(_) => return Err(Malformed("an unknown CBOR type")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests() {
        // {"cmd": "status"}
        assert_eq!(
            request("status", &[]),
            [
                0xA1, 0x63, b'c', b'm', b'd', 0x66, b's', b't', b'a', b't', b'u', b's'
            ]
        );
        let r = request(
            "derive",
            &[
                ("path", Arg::Path(&[0x8000_0054, 0x8000_0000])),
                ("nonce", Arg::Bytes(&[1, 2])),
                ("master", Arg::Bool(true)),
                ("slot", Arg::Uint(3)),
            ],
        );
        let m = Map::read(&r).unwrap();
        assert_eq!(m.text("cmd").unwrap(), "derive");
        assert_eq!(m.numbers("path").unwrap(), [0x8000_0054, 0x8000_0000]);
        assert_eq!(m.bytes("nonce").unwrap(), [1, 2]);
        assert!(m.flag("master").unwrap());
        assert!(!m.flag("absent").unwrap());
        assert_eq!(m.uint("slot").unwrap(), 3);
        assert!(m.array::<3>("nonce").is_err());
    }

    /// A SATSCARD's status as firmware 1.0.3 sends it (an indefinite map),
    /// with made-up values.
    #[test]
    fn satscard_status() {
        let hex = "bf6570726f746f016376657265312e302e336562697274681a000c350065736c6f747382010a646164647278236263317177353038643671655f5f5f7a6172766172793063357877376b763866337434667075626b657958210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817986a636172645f6e6f6e63655042000102030405060708090a0b0c0d0eff";
        let b: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let m = Map::read(&b).unwrap();
        assert_eq!(m.uint("proto").unwrap(), 1);
        assert_eq!(m.text("ver").unwrap(), "1.0.3");
        assert_eq!(m.numbers("slots").unwrap(), [1, 10]);
        assert_eq!(
            m.text("addr").unwrap(),
            "bc1qw508d6qe___zarvary0c5xw7kv8f3t4"
        );
        assert_eq!(m.array::<16>("card_nonce").unwrap()[0], 0x42);
    }

    #[test]
    fn strict_reading() {
        // Not a map, trailing data, duplicate key, an indefinite map
        // without its break.
        assert!(Map::read(&[0x01]).is_err());
        assert!(Map::read(&[0xBF, 0x61, b'a', 0x01]).is_err());
        // Text in chunks is joined.
        let m = Map::read(&[0xA1, 0x61, b'v', 0x7F, 0x61, b'1', 0x62, b'.', b'0', 0xFF]).unwrap();
        assert_eq!(m.text("v").unwrap(), "1.0");
        assert!(Map::read(&[0xA0, 0x00]).is_err());
        assert!(Map::read(&[0xA2, 0x61, b'a', 0x01, 0x61, b'a', 0x02]).is_err());
        assert!(Map::read(&[0xBF, 0xFF]).unwrap().get("a").is_none());
        assert!(Map::read(&[0x9F, 0xFF]).is_err());
        assert!(Map::read(&[]).is_err());
        assert!(Map::read(&[0xA0]).is_ok());
        // Nested deeper than three.
        assert!(Map::read(&[0xA1, 0x61, b'a', 0x81, 0x81, 0x81, 0x00]).is_err());
        // A float and a tagged value are read and passed over.
        let m = Map::read(&[0xA2, 0x61, b'f', 0xF9, 0x3C, 0x00, 0x61, b't', 0xC1, 0x01]).unwrap();
        assert!(m.has("f") && m.uint("t").is_err());
        // A key that is a number.
        assert!(Map::read(&[0xA1, 0x01, 0x01]).is_err());
        // Too many items claimed.
        assert!(Map::read(&[0xA1, 0x61, b'a', 0x99, 0xFF, 0xFF]).is_err());
    }
}
