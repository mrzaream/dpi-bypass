//! Message protocol between the unprivileged GUI and the privileged service
//! (access-controlled named pipe). Frames are a little-endian u32 length
//! followed by UTF-8 JSON.

use std::io::{self, Read, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::autotune::RankedStrategy;
use crate::config::Config;
use crate::diagnostics::Diagnosis;
use crate::engine::EngineStats;

pub const PIPE_NAME: &str = r"\\.\pipe\dpi-bypass-control";
/// Hard upper bound for any single IPC frame (4 MiB).
pub const MAX_FRAME: usize = 4 * 1024 * 1024;
/// SDDL for the pipe: SYSTEM and Administrators full control, interactive
/// users read/write only (enough to issue requests and read responses).
pub const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Ping,
    Status,
    Start,
    Stop,
    GetConfig,
    SetConfig { config: Config },
    /// Test strategy candidates against the given domains (or the include
    /// list when `domains` is empty). Engine must be running.
    Autotune { domains: Vec<String>, attempts: u32 },
    /// Run diagnostics for the given domains (or the include list when empty).
    Diagnose { domains: Vec<String> },
    TailLog { lines: usize },
    ClearLog,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StatusInfo {
    pub running: bool,
    pub active_profile: String,
    pub network_id: String,
    pub uptime_s: u64,
    pub stats: EngineStats,
    pub last_error: Option<String>,
    pub windivert_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AutotuneReport {
    pub network_id: String,
    pub domains: Vec<String>,
    pub trials: Vec<RankedStrategy>,
    pub chosen: Option<String>,
    pub saved: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Response {
    Pong,
    Ok,
    Status { status: StatusInfo },
    Config { config: Config },
    Autotune { report: AutotuneReport },
    Diagnoses { items: Vec<Diagnosis> },
    Log { lines: Vec<String> },
    Error { message: String },
}

pub fn encode_frame<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    let payload = serde_json::to_vec(value).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if payload.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

pub fn write_frame<W: Write, T: Serialize>(w: &mut W, value: &T) -> io::Result<()> {
    let frame = encode_frame(value)?;
    w.write_all(&frame)?;
    w.flush()
}

/// Read one frame. Returns Ok(None) on a clean EOF before the length prefix.
pub fn read_frame<R: Read, T: DeserializeOwned>(r: &mut R) -> io::Result<Option<T>> {
    let mut len_buf = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        match r.read(&mut len_buf[got..]) {
            Ok(0) => {
                if got == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated frame header"));
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad frame length"));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    let v = serde_json::from_slice(&payload).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(v))
}

/// Decode one complete frame from a byte slice (used by tests).
pub fn decode_frame<T: DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    let mut cur = bytes;
    let v = read_frame::<_, T>(&mut cur)?.ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "empty"))?;
    if !cur.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "trailing bytes"));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_response_roundtrip() {
        let req = Request::SetConfig { config: Config::default() };
        let bytes = encode_frame(&req).unwrap();
        let back: Request = decode_frame(&bytes).unwrap();
        assert_eq!(req, back);

        let rsp = Response::Status {
            status: StatusInfo {
                running: true,
                active_profile: "split_sni".into(),
                network_id: "192.168.1".into(),
                uptime_s: 12,
                stats: EngineStats::default(),
                last_error: None,
                windivert_version: "2.2.2".into(),
            },
        };
        let bytes = encode_frame(&rsp).unwrap();
        let back: Response = decode_frame(&bytes).unwrap();
        assert_eq!(rsp, back);
    }

    #[test]
    fn rejects_bad_lengths_and_eof() {
        assert!(read_frame::<_, Request>(&mut &[][..]).unwrap().is_none());
        let bad = (MAX_FRAME as u32 + 1).to_le_bytes();
        assert!(read_frame::<_, Request>(&mut &bad[..]).is_err());
        let short = [1u8, 0, 0, 0, b'{'];
        assert!(read_frame::<_, Request>(&mut &short[..]).is_err());
    }
}
