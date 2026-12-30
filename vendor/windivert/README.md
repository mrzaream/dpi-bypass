# Bundled WinDivert files

These files are unmodified copies from the official **WinDivert 2.2.2-A**
x64 release archive (`WinDivert-2.2.2-A.zip`, release v2.2.2 of
<https://github.com/basil00/WinDivert>, also published at <https://reqrypt.org/windivert.html>).

| File | SHA-256 |
|------|---------|
| `x64/WinDivert.dll` | `c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2` |
| `x64/WinDivert64.sys` | `8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2` |
| `WinDivert-2.2.2-A.zip` (not bundled) | `63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15` |

`WinDivert64.sys` carries the official Authenticode signature. The service
verifies both hashes at every start (`dpi-service verify` does the same from
the command line) and refuses to load the driver if they do not match.

`LICENSE` is the upstream GNU LGPL v3 text. The installer copies it next to the
binaries as `WinDivert-LICENSE.txt`. The library is used as an unmodified DLL
(linked at run time with `LoadLibraryW`), which is the LGPL's "work that uses
the library" case; relinking with a modified WinDivert is possible by replacing
the two files next to the executables (the hash check in `src/lib.rs` would
then need updating, as it would for any modified library).
