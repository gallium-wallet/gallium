//! Framing: a 4-byte big-endian length, then that many bytes of JSON.
//!
//! The reader treats its input as hostile: a length above [`MAX_FRAME`] is
//! rejected, memory grows only as bytes actually arrive, and a frame must be
//! one complete JSON value of the expected type (unknown fields included) or
//! the stream is abandoned. There is no resynchronisation: after any error the pipe is
//! closed.

use std::io::{self, Read, Write};

use serde::Serialize;
use serde::de::DeserializeOwned;

/// Largest accepted frame (64 MiB). Only a wallet's save and its opening
/// answer get big (its history cache, about 310 bytes per transaction):
/// room for some 200k transactions.
pub const MAX_FRAME: usize = 64 << 20;

/// Writes one frame and flushes it.
pub fn write_frame<W: Write, T: Serialize>(w: &mut W, msg: &T) -> io::Result<()> {
    write_frame_max(w, msg, MAX_FRAME)
}

pub(crate) fn write_frame_max<W: Write, T: Serialize>(
    w: &mut W,
    msg: &T,
    max: usize,
) -> io::Result<()> {
    let body = serde_json::to_vec(msg).map_err(io::Error::other)?;
    if body.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("frame of {} bytes exceeds {max}", body.len()),
        ));
    }
    let mut buf = Vec::with_capacity(4 + body.len());
    buf.extend_from_slice(&(body.len() as u32).to_be_bytes());
    buf.extend_from_slice(&body);
    // One write per frame, so a frame is never interleaved with another.
    w.write_all(&buf)?;
    w.flush()
}

/// Reads one frame. `Ok(None)`: the other side closed the pipe cleanly
/// (end of stream between frames). End of stream inside a frame, an
/// oversized length or a body that does not parse are errors.
pub fn read_frame<R: Read, T: DeserializeOwned>(r: &mut R) -> io::Result<Option<T>> {
    read_frame_max(r, MAX_FRAME)
}

/// [`read_frame`] with a limit of its own.
pub fn read_frame_max<R: Read, T: DeserializeOwned>(
    r: &mut R,
    max: usize,
) -> io::Result<Option<T>> {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match r.read(&mut len[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame of {len} bytes exceeds {max}"),
        ));
    }
    // Grows with the data that arrives, not with the length claimed.
    let mut body = Vec::with_capacity(len.min(1 << 20));
    r.by_ref().take(len as u64).read_to_end(&mut body)?;
    if body.len() < len {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
