# Architecture

Certificate Workbench is a Wails desktop application. The React interface in `frontend/src` calls Go methods on `App`. Go owns workspace state, native file pickers, confirmation dialogs and network approvals.

- `internal/certificates` and `internal/requests` decode X.509 certificates and PKCS#10 requests. Request generation creates fresh keys.
- `internal/chains` models a selected path and trust profile. Go builds candidate paths and sends the selected path to the OpenSSL helper for explicit validation. It keeps path, name, usage and revocation results separate.
- `internal/network` plans AIA, OCSP, CRL and TLS connections. `internal/revocation` authenticates and evaluates evidence against a selected issuer. The Windows and macOS adapters read system trust and proxy settings.
- `native/openssl-helper` handles PFX, key encryption and matching, chain verification and TLS capture. Go launches the bundled helper through a [bounded local protocol](helper-protocol.md) and supplies the network stream for TLS Inspector.
- `internal/workspace` manages local storage, file permissions and collision handling. Imported and generated files live in separate areas. Confirmed replacements leave previous contents in the workspace's private transaction folder.

The executable embeds the compiled frontend. Native helpers are packaged alongside it. End users do not need the Go or JavaScript toolchains. See [network and revocation](network-and-revocation.md) and [Windows build notes](windows-build.md) for platform boundaries.
