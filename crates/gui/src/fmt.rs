//! Formatting of amounts, addresses and times.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    Btc,
    Sat,
}

fn group3(mut n: u64) -> String {
    let mut parts = Vec::new();
    loop {
        if n < 1000 {
            parts.push(n.to_string());
            break;
        }
        parts.push(format!("{:03}", n % 1000));
        n /= 1000;
    }
    parts.reverse();
    parts.join(" ")
}

/// "1 234.05 000 000" — the 8 decimals grouped 2+3+3 so the sats are readable.
pub fn btc(v: u64) -> String {
    let int = v / 100_000_000;
    let frac = v % 100_000_000;
    format!(
        "{}.{:02} {:03} {:03}",
        group3(int),
        frac / 1_000_000,
        (frac / 1000) % 1000,
        frac % 1000
    )
}

pub fn amount(v: u64, unit: Unit) -> String {
    match unit {
        Unit::Btc => format!("{} BTC", btc(v)),
        Unit::Sat => format!("{} sat", group3(v)),
    }
}

/// Amount without unit, for table columns whose header names the unit.
pub fn plain(v: u64, unit: Unit) -> String {
    match unit {
        Unit::Btc => btc(v),
        Unit::Sat => group3(v),
    }
}

pub fn plain_signed(v: i64, unit: Unit) -> String {
    let sign = if v < 0 { "−" } else { "+" };
    format!("{sign}{}", plain(v.unsigned_abs(), unit))
}

pub fn unit_name(unit: Unit) -> &'static str {
    match unit {
        Unit::Btc => "BTC",
        Unit::Sat => "sat",
    }
}

pub fn signed(v: i64, unit: Unit) -> String {
    let sign = if v < 0 { "−" } else { "+" };
    format!("{sign}{}", amount(v.unsigned_abs(), unit))
}

pub fn sats(v: u64) -> String {
    format!("{} sat", group3(v))
}

/// Parses an amount typed in `unit`. Accepts spaces and either '.' or ','.
pub fn parse_amount(s: &str, unit: Unit) -> Option<u64> {
    let s: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '_')
        .collect();
    let s = s.replace(',', ".");
    if s.is_empty() {
        return None;
    }
    match unit {
        Unit::Sat => s.parse().ok(),
        Unit::Btc => {
            let (int, frac) = s.split_once('.').unwrap_or((&s, ""));
            if frac.len() > 8
                || !int.chars().all(|c| c.is_ascii_digit())
                || !frac.chars().all(|c| c.is_ascii_digit())
            {
                return None;
            }
            let int: u64 = if int.is_empty() { 0 } else { int.parse().ok()? };
            let frac: u64 = format!("{frac:0<8}").parse().ok()?;
            int.checked_mul(100_000_000)?.checked_add(frac)
        }
    }
}

/// An address in groups of 4, with the first and last group marked for
/// emphasis, the way hardware wallets show them.
pub fn groups(addr: &str) -> Vec<(String, bool)> {
    let chunks: Vec<String> = addr
        .chars()
        .collect::<Vec<_>>()
        .chunks(4)
        .map(|c| c.iter().collect())
        .collect();
    let n = chunks.len();
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, c)| (c, i == 0 || i + 1 == n))
        .collect()
}

/// Shortened form for tables: first and last 8 characters.
pub fn short(s: &str) -> String {
    if s.len() <= 20 {
        return s.into();
    }
    format!("{}…{}", &s[..8], &s[s.len() - 8..])
}

/// UTC "YYYY-MM-DD HH:MM".
pub fn date(ts: u64) -> String {
    let days = (ts / 86_400) as i64;
    let secs = ts % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + (m <= 2) as i64;
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        secs / 3600,
        (secs / 60) % 60
    )
}

pub fn rgb(c: [u8; 3]) -> slint::Color {
    slint::Color::from_rgb_u8(c[0], c[1], c[2])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(btc(5_000_000), "0.05 000 000");
        assert_eq!(btc(123_456_789_012), "1 234.56 789 012");
        assert_eq!(amount(1_234_567, Unit::Sat), "1 234 567 sat");
        assert_eq!(parse_amount("0.0005", Unit::Btc), Some(50_000));
        assert_eq!(parse_amount("1 234", Unit::Sat), Some(1234));
        assert_eq!(parse_amount("0.000000001", Unit::Btc), None);
        assert_eq!(date(1_700_000_000), "2023-11-14 22:13");
    }
}
