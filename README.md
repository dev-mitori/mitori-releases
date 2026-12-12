# Mitori releases

Installers for [Mitori](https://getmitori.com) and the feed installed apps update from.

Application packages arrive as drafts from the private app repository. Review the packages and multilingual notes before deliberately publishing. Windows keeps its legacy `stable/latest.json`, EXE fields and download redirect; signed releases also offer MSIX/App Installer. Apple Silicon macOS and Linux x86_64 advance independently at `stable/macos-aarch64/latest.json` and `stable/linux-x86_64/latest.json`.

The publication workflow validates target package metadata, checksums, real updater signatures and signed app versions, package architecture and complete corresponding source. Valid targets advance together in one `gh-pages` commit; missing or rejected targets retain their previous working feeds. The additive `download` object distinguishes Mac DMG initial installation from app updater archives. New Mac/Linux packages remain previews until native evidence establishes support.

Run the workflow manually with an existing tag to validate into an Actions artifact without committing any feed change. Source prereleases never advance application feeds. Never upload updater private keys or passwords: `scripts/updater-public.key` is public verification material only.

`.github/workflows/publish-latest.yml` and all `scripts/` files are identical to the app repository's `release/public-repo/` template. Change both copies together. Full setup, source publication and validation instructions live in the app's `docs/releasing.md` and `docs/signed-updates.md`.
