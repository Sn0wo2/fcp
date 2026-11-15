# Bundled WinDivert drivers

`WinDivert32.sys` and `WinDivert64.sys` are the unmodified signed drivers from
the official WinDivert 2.2.2-A x86/x64 binary distribution:

- Upstream project: <https://reqrypt.org/windivert.html>
- Release: <https://github.com/basil00/WinDivert/releases/tag/v2.2.2>
- License: dual licensed under LGPL-3.0 or GPL-2.0; the full upstream license
  text is preserved in [`WINDIVERT-LICENSE.txt`](WINDIVERT-LICENSE.txt).

| File | SHA-256 |
| --- | --- |
| `WinDivert.dll` (x64) | `c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2` |
| `x86/WinDivert.dll` | `463e3b48faa8945767aea2e340276330187f0574ab4dcfbe95695c2f5c77359f` |
| `WinDivert32.sys` | `2f43f4251be4d72dd56c91bf6cce475d379eb9ba6c4dda2be3022ea633d5e807` |
| `WinDivert64.sys` | `8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2` |

x86/x64 drivers are the unmodified signed binaries from the official
WinDivert 2.2.2-A distribution; the companion DLLs are built from the
WinDivert 2.2.2 source bundled by `windivert-sys` 0.10.0 and named after their
architecture (root `WinDivert.dll` is x64, `x86/WinDivert.dll` is x86).
Runtime packaging places the matching DLL next to the executable together with
the matching driver (`WinDivert32.sys` for x86 or `WinDivert64.sys` for x64).

ARM64: no official ARM64 driver exists upstream (WinDivert issue #236/#379).
The FCP backend on ARM64 dynamically loads whatever `WinDivert.dll` is found
via the standard DLL search path, so a user-supplied ARM64 build of
`WinDivert.dll` plus a `WinDivert64.sys` ARM64 driver (built from source with
the WDK and loaded in test-signing mode) works without any code change. Both
the DLL and the driver must be ARM64 binaries.
