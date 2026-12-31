# ARJO Hash Guide

## What ARJO Hash does

ARJO Hash computes cryptographic checksums (hashes) of files and text,
verifies checksum files, compares files and digests, and computes keyed
HMACs. Everything runs locally and offline: no accounts, no analytics, no
network requests. The three round links at the bottom of the app open in
your browser only when you click them.

## Algorithms

MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA3-224, SHA3-256,
SHA3-384, SHA3-512, BLAKE2s-256 and BLAKE2b-512. MD5 and SHA-1 are broken
for security purposes and are included only so you can check old checksum
files; for anything new prefer SHA-256, SHA3-256 or BLAKE2.

## Hashing files

Drop files onto the File view or choose them with the button. Files are
read in 1 MiB chunks and every selected algorithm is computed in the same
single pass, so a 10 GB file hashes with the same small memory use as a
text file. Progress is shown while hashing and any job can be cancelled.
If a file changes while it is being hashed, the result is discarded and
you are told, rather than being shown a digest of a torn read. Folders,
pipes and devices are refused instead of being opened.

Paste an expected digest and ARJO Hash tells you which algorithm it could
belong to and whether it matches. Note that digest length alone cannot
distinguish SHA-256 from SHA3-256 or BLAKE2s-256 (all 64 hex digits), or
SHA-512 from SHA3-512 or BLAKE2b-512 (all 128).

Digests can be copied as hex (lowercase, or uppercase with the A-F toggle)
or as Base64.

## Text

Type or paste text, or switch the input format to hex or Base64 bytes.
UTF-16LE is available for matching tools that hash Windows-style text.
Digests update as you type. The text itself is never stored.

## Batch folder

Hash every file in a folder (optionally only names matching a pattern such
as `*.iso` or `*.zip; *.tar`), see duplicate files grouped by identical
digest, and export a standard sums file. Up to 10,000 files per batch;
hitting the limit is reported, not hidden. Symlinked folders are not
followed, so link loops cannot hang the scan; symlinked files are hashed
through their target, and broken links are listed as skipped.

## Verifying a sums file

Choose a checksum file such as `SHA256SUMS`. Entries are resolved relative
to the folder containing the sums file, exactly like the GNU tools. Both
GNU format (`hex  path`, with `*path` for binary) and BSD format
(`SHA256 (path) = hex`) are understood, including paths with spaces and
escaped newlines. Each file is reported as OK, mismatch, missing or error,
and lines that cannot be parsed are listed rather than silently skipped.
When a digest length is ambiguous, the algorithm you select in the Verify
view is assumed; BSD-style lines name their algorithm and are never
ambiguous.

## Compare

Paste two digests to check whether they are identical (case and spacing
are ignored), or choose two files: both are hashed with SHA-256 and
SHA3-256 and reported identical only when size and both digests agree.

## HMAC

Turn on HMAC in the File or Text view and enter a key as text, hex or
Base64. The key is used in memory for that computation only: it is never
stored, logged or included in exported reports.

## Exporting

Reports can be saved as plain text, JSON or CSV, and file/batch results
also as a GNU-format sums file that standard tools can verify. A report is
only reported as saved after it has been written and its size checked.
CSV cells that could be read as spreadsheet formulas are neutralized.

## Keyboard shortcuts

- `M` — open / close the menu
- `1`…`7` — switch view (File, Text, Batch, Verify, Compare, History, Guide)
- `Esc` — close menu or dialog

## Privacy

Settings and history (file names and digests only) live in one local file
in your user data folder with owner-only permissions and a backup copy for
corruption recovery. Hashed text and HMAC keys are never written to disk.

© A.R.J
