# Windows x64 build (0.10.4)

The distributed ZIP is a portable Windows 10/11 x64 build, cross-compiled on macOS. It contains the GUI, a statically linked OpenSSL helper, a separate offline diagnostic executable, instructions and licenses. Windows x86/ARM64 are not target artifacts. The local Go version is 1.26.11; frontend dependencies are locked in pnpm-lock.yaml. No Windows runtime execution has been claimed.

## Reproduction on macOS

Use Go 1.26.11, Node.js with pnpm, the two archives in scripts/windows-toolchain.lock.json, Perl and Make. Download the archives from their official release URLs and verify their SHA-256 before extraction. LLVM-MinGW 20260908 includes a universal macOS host compiler with Windows UCRT targets. OpenSSL is 3.5.9. These are build dependencies only; users do not install them. Build paths should be absolute.

```sh
export WORKBENCH_WINDOWS_TOOLCHAIN=/absolute/path/to/llvm-mingw-20260908-ucrt-macos-universal
export WORKBENCH_OPENSSL_SOURCE=/absolute/path/to/openssl-3.5.9
pnpm --dir frontend install --frozen-lockfile
pnpm --dir frontend build
sh scripts/build-helper-windows.sh
sh scripts/package-windows.sh
```

The OpenSSL script uses a dedicated build/windows-openssl-3.5.9 directory. Start from a fresh build directory if changing compilers or source versions: its existing Makefile is intentionally reused for incremental builds. Options include mingw64, no-shared, no-module, no-tests, no-docs and no-asm. The helper is statically linked to libssl/libcrypto and compiler runtime; it imports only Windows system/UCRT DLLs. OpenSSL legacy provider support remains built in for supported legacy PFX decoding. Host system OpenSSL binaries/DLLs are never searched at runtime.

The packaging script compiles an amd64 COFF resource with the application manifest and version. The GUI is built with desktop,production,wv2runtime.error and the Windows GUI subsystem. Its manifest requests asInvoker, long-path awareness and per-monitor DPI awareness. The temporary resource_windows_amd64.syso is removed afterward. This is a repeatable recipe with pinned inputs; bit-for-bit reproducibility across all host tool versions is not claimed.

Output: build/windows/Certificate Workbench/. Keep all files together. ZIP this directory with its parent name. The distribution has no Authenticode signature; no signing certificate has been supplied. No installer, administrator elevation, registry changes, trust installation, startup tasks or automatic updates are part of this package.

## Windows integration

- Bundled helper paths are absolute, next to the executable, and end in .exe on Windows. No PATH/workspace search. Helper subprocesses hide their console windows and retain the existing restricted environment.
- WebView2 uses %LOCALAPPDATA%/Certificate Workbench/WebView2. The Wails error strategy prevents automatic runtime installation. The runtime itself is managed by Microsoft/IT separately.
- Windows DLL search is limited to the application directory and System32. The helper's only dynamic imports are Windows system/UCRT libraries.
- trust.ReadSystem reads logical ROOT, CA and Disallowed stores in CurrentUser and LocalMachine read-only. Missing optional CA/Disallowed stores count as empty; other errors prevent a complete trust verdict. Enumeration is bounded to 8192 certificates/32 MiB. No private-key API is called.
- ROOT entries become conservative anchor candidates; CA entries remain path-building candidates; Disallowed overrides trust. EKU/root-program constraint metadata produces Unsupported. Imported copies cannot erase these decisions.
- An exact path that passes OpenSSL and terminates at a system anchor also passes Windows offline chain/base or SSL policy. URL retrieval is cache-only, AIA/root auto-update disabled. A different native path returns Unknown instead of silently changing the user's selection. Native system state can change after the snapshot and is checked again at validation. Custom additions remain explicitly simulated trust.
- NTFS key/container areas retain protected DACLs for the current user and SYSTEM. The local Administrators group is accepted as the owner only when it is enabled in the caller's token. When a handle with permission to change the DACL is opened, its volume and file ID must match the already-open workspace object before the DACL is changed. The diagnostic checks the resulting file DACL. An error prevents private writes.

## Validation

Cross-compile every test package (do not call this a runtime test). Inspect PE machine type, subsystem, manifest/version resources, ASLR/DEP and DLL imports. Run the common Go suite with the macOS helper, race detection, Go vet and frontend tests/build. The portable checker then enables the first Windows runtime test with generated material only: Unicode temporary workspace/lock, private write/overwrite/rollback/DACL, encrypted key and CSR matching, PFX round trip, exact custom chain, TLS 1.3 over net.Pipe, WebView2 and public trust enumeration.

Windows-specific tests also check read-only enumeration and rejection of a supplied untrusted root by the native path gate. These were compiled on the Mac; they still require actual Windows execution. Real file dialogs, corporate policy, antivirus, VPN/proxy and NTFS behavior on the user's chosen project directory remain machine-specific checks.

Primary references:

- [LLVM-MinGW project](https://github.com/mstorsjo/llvm-mingw) and its pinned release assets.
- [OpenSSL 3.5.9 release](https://github.com/openssl/openssl/releases/tag/openssl-3.5.9).
- [Microsoft CertOpenStore](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certopenstore).
- [Microsoft CertGetCertificateChain](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certgetcertificatechain).
- [Microsoft WebView2 distribution](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution).
