# ARJO Hash

Offline hash and checksum studio for Linux. ARJO Hash computes MD5,
SHA-1/224/256/384/512, SHA3-224/256/384/512 and BLAKE2s/BLAKE2b digests of
files and text, verifies checksum (sums) files, hashes whole folders,
compares files and digests, and computes keyed HMACs. Nothing leaves your
device: no accounts, no analytics, no network requests.

![ARJO Hash icon](assets/icon-256.png)

## Features

- **File hashing** — drop files in or choose them; every selected algorithm
  is computed in one streamed pass (1 MiB chunks), so multi-gigabyte files
  hash with small, constant memory. Progress and cancel included. If a file
  changes while it is being hashed, the torn result is discarded and you are
  told instead of being shown a wrong digest.
- **Expected-digest check** — paste a digest and ARJO Hash tells you which
  algorithms its length could belong to (SHA-256, SHA3-256 and BLAKE2s-256
  are all 64 hex digits) and whether it matches.
- **Text hashing** — live digests while you type, with UTF-8, UTF-16LE, hex
  and Base64 input formats.
- **Batch folder** — hash every file in a folder (recursive, hidden-file and
  name-pattern options, up to 10,000 files), with duplicate files grouped by
  identical digest. Symlinked folders are not followed.
- **Verify sums file** — GNU (`hex  path`, `*path`) and BSD
  (`SHA256 (path) = hex`) formats, paths with spaces and escaped newlines
  included. Every entry is reported OK / mismatch / missing / error, and
  unparsable lines are listed, never silently skipped.
- **Compare** — two digests, or two files by size + SHA-256 + SHA3-256.
- **HMAC** — keyed hashing for files and text with text, hex or Base64 keys.
  Keys are used in memory only: never stored, logged or exported.
- **Export** — text, JSON and CSV reports, plus standard GNU-format sums
  files that other tools can verify. Exports are size-verified after writing.
- **History** — recent file names and digests kept locally (hashed text and
  HMAC keys are never stored), clearable at any time.
- **Guide** built into the app, plus [GUIDE.md](GUIDE.md) in this repository.

MD5 and SHA-1 are included for compatibility with old checksum files; they
are not safe for security purposes. Prefer SHA-256, SHA3-256 or BLAKE2.

## Privacy

Settings and history live in one local file in your user data folder,
written atomically with owner-only permissions and a backup copy for
corruption recovery. The three round links in the app open in your browser
only when you click them.

## Install

Download the AppImage or `.deb` from the releases page.

- AppImage: `chmod +x ARJO-Hash-*.AppImage && ./ARJO-Hash-*.AppImage`
- Debian/Ubuntu: `sudo apt install ./arjo-hash_*.deb`

## Development

```sh
npm install
npm test          # unit + engine tests (node --test)
npm run test:smoke  # headless Electron smoke under Xvfb
npm start
npm run dist:linux  # AppImage + deb into dist/
```

## License

Proprietary. See [LICENSE](LICENSE).

© A.R.J
