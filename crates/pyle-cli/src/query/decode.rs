//! The binary format of PostgreSQL, type by type, for [`Cell`]. Dates and
//! times are written in ISO 8601, in UTC for those with a time zone. A type
//! not known here comes as text when it reads as text, else as bytes: cast
//! it (`::text`) to see it as PostgreSQL writes it.

use std::error::Error;

use tokio_postgres::types::{Kind, Type};

use super::cell::Cell;
use super::time;

type Failure = Box<dyn Error + Sync + Send>;

pub fn value(ty: &Type, raw: &[u8]) -> Result<Cell, Failure> {
    match ty.kind() {
        Kind::Array(element) => return array(element, raw),
        Kind::Domain(base) => return value(base, raw),
        Kind::Enum(_) => return Ok(Cell::Text(utf8(raw)?)),
        _ => {}
    }
    let mut bytes = Reader(raw);
    let cell = match ty.oid() {
        16 => Cell::Bool(bytes.take::<1>()?[0] != 0),
        21 => Cell::Int(bytes.i16()?.into()),
        23 => Cell::Int(bytes.i32()?.into()),
        20 => Cell::Int(bytes.i64()?),
        // oid, regproc, xid, cid, regclass, regtype.
        26 | 24 | 28 | 29 | 2205 | 2206 => Cell::Int(bytes.u32()?.into()),
        700 => Cell::Float(f32::from_be_bytes(bytes.take()?).into()),
        701 => Cell::Float(f64::from_be_bytes(bytes.take()?)),
        1700 => Cell::Decimal(numeric(&mut bytes)?),
        790 => Cell::Decimal(money(bytes.i64()?)),
        // text, varchar, bpchar, name, unknown, "char", xml, citext and the like.
        25 | 1043 | 1042 | 19 | 705 | 18 | 142 => Cell::Text(utf8(raw)?),
        114 => json(raw)?,
        // jsonb: a version byte, then the text.
        3802 => json(raw.get(1..).ok_or("empty jsonb")?)?,
        17 => Cell::Bytes(raw.to_vec()),
        2950 => Cell::Text(uuid(&bytes.take::<16>()?)),
        1082 => Cell::Text(time::date(bytes.i32()?)),
        1114 => Cell::Text(time::timestamp(bytes.i64()?, false)),
        1184 => Cell::Text(time::timestamp(bytes.i64()?, true)),
        1083 => Cell::Text(time::time_of_day(bytes.i64()?)),
        1266 => {
            let micros = bytes.i64()?;
            Cell::Text(time::time_with_zone(micros, bytes.i32()?))
        }
        1186 => {
            let micros = bytes.i64()?;
            let (days, months) = (bytes.i32()?, bytes.i32()?);
            Cell::Text(time::interval(months, days, micros))
        }
        869 | 650 => Cell::Text(inet(&mut bytes)?),
        _ => return Ok(unknown(raw)),
    };
    Ok(cell)
}

/// A type of an extension, a range, a composite: as text when it is one.
fn unknown(raw: &[u8]) -> Cell {
    match std::str::from_utf8(raw) {
        Ok(text) if !text.is_empty() && !text.chars().any(|c| c.is_control() && c != '\n') => {
            Cell::Text(text.to_owned())
        }
        _ => Cell::Bytes(raw.to_vec()),
    }
}

fn utf8(raw: &[u8]) -> Result<String, Failure> {
    Ok(std::str::from_utf8(raw)?.to_owned())
}

fn json(raw: &[u8]) -> Result<Cell, Failure> {
    Ok(Cell::Json(serde_json::from_slice(raw)?))
}

fn array(element: &Type, raw: &[u8]) -> Result<Cell, Failure> {
    let mut bytes = Reader(raw);
    let dimensions = bytes.i32()?;
    let _has_nulls = bytes.i32()?;
    let _element_oid = bytes.u32()?;
    let mut lengths = Vec::new();
    for _ in 0..dimensions {
        lengths.push(usize::try_from(bytes.i32()?)?);
        let _lower_bound = bytes.i32()?;
    }
    if lengths.is_empty() {
        return Ok(Cell::Array(Vec::new()));
    }
    let cell = nested(element, &mut bytes, &lengths)?;
    Ok(cell)
}

/// One dimension of an array, the next ones inside each of its elements.
fn nested(element: &Type, bytes: &mut Reader<'_>, lengths: &[usize]) -> Result<Cell, Failure> {
    let mut cells = Vec::with_capacity(lengths[0].min(1024));
    for _ in 0..lengths[0] {
        let cell = if lengths.len() > 1 {
            nested(element, bytes, &lengths[1..])?
        } else {
            match bytes.i32()? {
                -1 => Cell::Null,
                length => value(element, bytes.slice(usize::try_from(length)?)?)?,
            }
        };
        cells.push(cell);
    }
    Ok(Cell::Array(cells))
}

/// `numeric`: groups of four decimal digits, a weight, a sign, a scale.
pub(super) fn numeric(bytes: &mut Reader<'_>) -> Result<String, Failure> {
    let count = usize::try_from(bytes.i16()?)?;
    let weight = i32::from(bytes.i16()?);
    let sign = bytes.u16()?;
    let scale = usize::from(bytes.u16()?);
    let digits = (0..count)
        .map(|_| bytes.i16())
        .collect::<Result<Vec<_>, _>>()?;
    match sign {
        0xC000 => return Ok("NaN".into()),
        0xD000 => return Ok("Infinity".into()),
        0xF000 => return Ok("-Infinity".into()),
        _ => {}
    }
    let group = |index: i32| match usize::try_from(index) {
        Ok(index) => digits.get(index).copied().unwrap_or(0),
        Err(_) => 0,
    };
    let mut text = if sign == 0x4000 { "-" } else { "" }.to_owned();
    if weight < 0 {
        text.push('0');
    } else {
        text.push_str(&group(0).to_string());
        for index in 1..=weight {
            text.push_str(&format!("{:04}", group(index)));
        }
    }
    if scale > 0 {
        let mut fraction = String::new();
        let mut index = weight + 1;
        while fraction.len() < scale {
            fraction.push_str(&format!("{:04}", group(index)));
            index += 1;
        }
        fraction.truncate(scale);
        text.push('.');
        text.push_str(&fraction);
    }
    Ok(text)
}

/// `money`, in cents: the currency symbol depends on the server's locale
/// and is left out.
fn money(cents: i64) -> String {
    let sign = if cents < 0 { "-" } else { "" };
    let cents = cents.unsigned_abs();
    format!("{sign}{}.{:02}", cents / 100, cents % 100)
}

fn uuid(bytes: &[u8; 16]) -> String {
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// `inet` and `cidr`: a family, a prefix length, then the address.
fn inet(bytes: &mut Reader<'_>) -> Result<String, Failure> {
    let [family, bits, is_cidr, length] = bytes.take::<4>()?;
    let address = bytes.slice(usize::from(length))?;
    let (text, full) = match (family, address) {
        (2, &[a, b, c, d]) => (std::net::Ipv4Addr::new(a, b, c, d).to_string(), 32),
        (3, address) if address.len() == 16 => {
            let octets: [u8; 16] = address.try_into()?;
            (std::net::Ipv6Addr::from(octets).to_string(), 128)
        }
        _ => return Err("unknown address family".into()),
    };
    Ok(if is_cidr != 0 || bits != full {
        format!("{text}/{bits}")
    } else {
        text
    })
}

/// Reads a value from its start, failing on a short one.
pub(super) struct Reader<'a>(pub(super) &'a [u8]);

impl<'a> Reader<'a> {
    fn slice(&mut self, length: usize) -> Result<&'a [u8], Failure> {
        if self.0.len() < length {
            return Err("truncated value".into());
        }
        let (taken, rest) = self.0.split_at(length);
        self.0 = rest;
        Ok(taken)
    }

    fn take<const N: usize>(&mut self) -> Result<[u8; N], Failure> {
        Ok(self.slice(N)?.try_into()?)
    }

    fn i16(&mut self) -> Result<i16, Failure> {
        Ok(i16::from_be_bytes(self.take()?))
    }

    fn u16(&mut self) -> Result<u16, Failure> {
        Ok(u16::from_be_bytes(self.take()?))
    }

    fn i32(&mut self) -> Result<i32, Failure> {
        Ok(i32::from_be_bytes(self.take()?))
    }

    fn u32(&mut self) -> Result<u32, Failure> {
        Ok(u32::from_be_bytes(self.take()?))
    }

    fn i64(&mut self) -> Result<i64, Failure> {
        Ok(i64::from_be_bytes(self.take()?))
    }
}
