# Third-party notices

## WinDivert 2.2.2-A

- Project: <https://github.com/basil00/WinDivert> / <https://reqrypt.org/windivert.html>
- Release: v2.2.2 (`WinDivert-2.2.2-A.zip`, SHA-256
  `63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15`)
- Bundled files (unmodified, x64):

  | File | SHA-256 |
  |------|---------|
  | `WinDivert.dll` | `c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2` |
  | `WinDivert64.sys` | `8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2` |

- License: GNU Lesser General Public License v3.0. The complete upstream
  license text is in `vendor/windivert/LICENSE`; the installer copies it next
  to the executables as `WinDivert-LICENSE.txt`.
- Use: `WinDivert.dll` is loaded at run time with `LoadLibraryW` from the
  program folder. The application is a separate work that uses the library
  through its public interface (`WinDivertOpen`, `WinDivertRecvEx`,
  `WinDivertSend`, `WinDivertShutdown`, `WinDivertClose`, `WinDivertSetParam`).
  The library is unmodified; anyone may replace it (and `WinDivert64.sys`) with
  a modified build of their own. Because the service refuses to load files whose
  SHA-256 does not match the constants in `crates/dpi-service/src/lib.rs`,
  replacing the library requires rebuilding with the new hashes — the source for
  that is included.
- Copyright (c) 2018 Basil Forrester and the WinDivert contributors.

## Rust crates

The build depends on `serde`, `serde_json`, `serde_derive` and `sha2` (and
their transitive dependencies) from crates.io under their respective MIT /
Apache-2.0 licenses; they are statically linked into the executables by Cargo
as usual. Development-only dependencies for the fuzz targets (`arbitrary`,
`libfuzzer-sys`) are not part of the shipped binaries.

## Windows API

Windows system DLLs (kernel32, user32, shell32, gdi32, advapi32, winhttp,
iphlpapi) are called through FFI declarations and are part of Windows.
