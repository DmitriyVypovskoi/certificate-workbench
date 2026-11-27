# Public releases

Keep the repository limited to source, build scripts and documentation. Store binaries on the GitHub release page.

1. Use the version shown in the app and platform metadata. Build from a clean checkout with the locked OpenSSL source and the recipes in the [README](../README.md) and [Windows build notes](windows-build.md).
2. Run the full local test suite and review GitHub Actions. Verify the extracted macOS bundle with `codesign --verify --deep --strict`. On Windows, run `Check installation.cmd`, then check the GUI file picker, Overwrite and Rename, and a network confirmation.
3. Archive the whole Windows folder and the whole macOS app bundle as separate ZIPs. For macOS, use `ditto -c -k --sequesterRsrc --keepParent` to preserve bundle metadata. Include license notices, check that both archives extract, and generate `SHA256SUMS.txt` for the ZIPs.
4. Create a draft GitHub release targeting the reviewed commit with a tag such as `v0.10.2`. Attach both ZIPs and `SHA256SUMS.txt`. GitHub provides source archives for the tag automatically.
5. Review the download names and notes. Mark early builds as **Pre-release** and distinguish a build checked on macOS from a Windows run.
