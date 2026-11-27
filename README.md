# Certificate Workbench

A local desktop tool for inspecting X.509 certificates, building and verifying chains, checking revocation, generating certificate signing requests, and working with keys and PFX files. Built with Go, Wails and React.

## Download

Open [Releases](../../releases) and expand **Assets** on the latest preview.

| Platform | Asset | Requirements |
| --- | --- | --- |
| Windows x64 | `certificate-workbench-windows-x64-0.10.3.zip` | Windows 10 or 11, Microsoft Edge WebView2 Runtime |
| macOS Apple Silicon | `certificate-workbench-macos-arm64-0.10.3.zip` | macOS 12 or later |

Extract the entire ZIP. On Windows, keep the executable and helpers together. Run **Check installation.cmd** for offline diagnostics, then open **Certificate Workbench.exe**. On Mac, open **Certificate Workbench.app**. Assets include a SHA-256 checksum file. The Windows build is unsigned. The macOS build is ad hoc signed and has no Apple notarization. See the [Windows quick start](docs/windows-quick-start.txt) for more detail.

## What you can do

- **Certificates:** Import PEM text or a PEM, DER or PKCS#7 file. Inspect SANs, extensions and fingerprints, or compare two certificates. Build candidate chains using imported certificates, system trust and AIA, then edit and validate the selected path.
- **Revocation:** Check OCSP or CRL, including supported delta, scoped and indirect CRLs. Incomplete evidence is shown as unknown. Chain trust and revocation are separate results.
- **Requests:** Generate or decode a CSR. Prefill from a certificate, paste bulk DNS SANs and add IP, email, URI or UPN SANs. Generate RSA 2048/4096/8192 or EC P-256/P-384/P-521 keys with optional encryption.
- **Keys:** Inspect keys, match a key to a certificate, and assemble or extract a PFX.
- **TLS Inspector:** Capture the certificates presented by a server over TLS 1.2 or 1.3. Set the host, optional connection IP and SNI independently.

## Local files and network access

Choose a separate workspace on a local drive. Workbench separates imported files from generated files and stores chains, trust profiles, history and downloaded responses in the same workspace. Existing files require a native **Overwrite** or **Rename** decision.

Importing a file does not send a network request. AIA, OCSP, CRL and TLS Inspector use explicit actions. Network destinations are shown for confirmation by default. AIA and CRL use GET. OCSP can use GET or POST and sends a certificate identifier. Private keys and CSRs stay local. See [network and revocation](docs/network-and-revocation.md).

## Preview limits

Windows packages are built on macOS. Native GUI, corporate VPN and proxy behavior need testing on the target Windows machine. The app supports static system proxies. PAC/WPAD and proxy authentication are outside this preview. GOST, CryptoPro, mutual TLS and STARTTLS are outside this release.

## Build and test

Use Go 1.26.11, Node.js 24 and pnpm 11.25.0. On Apple Silicon, install the Xcode command-line tools. Download the OpenSSL source listed in [the build lock](scripts/windows-toolchain.lock.json) and verify its SHA-256 before extracting it.

```sh
export WORKBENCH_OPENSSL_SOURCE=/absolute/path/to/openssl-3.5.9
export WORKBENCH_OPENSSL_PREFIX="$PWD/build/openssl-sdk"
pnpm --dir frontend install --frozen-lockfile
pnpm --dir frontend test
pnpm --dir frontend build
go mod download
sh scripts/build-openssl-macos.sh
sh scripts/build-helper-macos.sh
sh scripts/build-test-fixtures-macos.sh
sh scripts/test-local.sh
sh scripts/build-trust-macos.sh
sh scripts/package-macos.sh
```

The macOS app is written to `build/desktop.noindex/Certificate Workbench.app`. See the [Windows build recipe](docs/windows-build.md), [architecture](docs/architecture.md) and [changelog](CHANGELOG.md).

## License

[MIT](LICENSE). Bundled dependencies retain their own licenses. See [third-party notices](THIRD-PARTY-NOTICES.txt).
