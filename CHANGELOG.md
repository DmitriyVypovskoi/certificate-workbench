# Changelog

## 0.10.4

- Recognize the built-in Windows Administrators group as a workspace owner when that group is enabled for the current process. Key and container DACLs still grant access only to the current user and LocalSystem.
- Added an NTFS test that exercises a workspace owned by the local Administrators group.

## 0.10.3

- Updated Windows workspace file and directory handling for protected NTFS permissions. The volume and file ID are checked before any permissions change.
- Fixed a leaked test handle after reopening a workspace and added native Windows checks for the resulting permissions.
- Limited the Windows CI suite to tests that can run without the bundled OpenSSL executable, and separated tests, vet and the desktop build into separate checks. The macOS suite still runs the full OpenSSL integration tests.

## 0.10.2

- Prepared the first public preview with portable Windows x64 and Apple Silicon macOS builds, license notices and SHA-256 checksums.
- Moved the bundled helper to the OpenSSL 3.5 LTS series.
- Updated Go to 1.26.11 and set macOS 12 as the deployment target for the app and native helpers.
- Made TLS Inspector reject malformed OCSP staple encodings consistently across OpenSSL versions.
- Added source build instructions and checks for macOS and Windows in GitHub Actions.

## 0.10.1

- Added native Windows confirmations with explicit choices and a safe default.
- Cleared stale revocation verdicts when a certificate or its issuer was replaced and stopped expired evidence from showing a current revocation alert.
- Stabilized the proxy CONNECT test.

## 0.10.0 and earlier

- Added the portable Windows build, read-only Windows trust integration and an offline installation checker.
- Introduced certificate inspection and comparison, editable certificate chains, AIA and revocation checks, CSR generation and decoding, local key and PFX operations, and TLS Inspector.
