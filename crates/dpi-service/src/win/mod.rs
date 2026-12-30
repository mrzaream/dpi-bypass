//! Windows-only implementation: WinDivert IO, WinHTTP DoH, named pipe,
//! Service Control Manager integration and runtime wiring.

pub mod doh_winhttp;
pub mod ffi;
pub mod netinfo;
pub mod pipe;
pub mod runtime;
pub mod service;
pub mod windivert_io;

pub use pipe::PipeClient;
