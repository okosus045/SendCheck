# SendCheck

**Preview 0.1.0** — [Download the complete source tree (ZIP)](SendCheck-0.1.0-source.zip). Extract the archive before running the instructions below. The package includes tests and all nested files.


**Know what you're about to share.** A free local preflight scanner for folders and ZIP archives. It helps catch mistakes before uploading or sending files. It does not send, extract, delete, rename, repair or execute anything.

[Русский README](README.ru.md)

## Start

Requires Python 3.10+; no third-party dependencies. Windows, Linux and macOS: from the source directory run:

```bash
python -m sendcheck.gui
```

On Windows use `py -m sendcheck.gui` or double-click `SendCheck.pyw` if Python owns the .pyw association. A standalone EXE is not included. Native Tk desktop window with folder/ZIP pickers, adjustable size limits, metadata-only mode, cancel, severity table, detail pane and local JSON export. Tk is optional for the CLI.

```bash
python -m sendcheck ./folder
python -m sendcheck package.zip --max-file-mib 20 --max-total-mib 80
python -m sendcheck package.zip --metadata-only --json
python -m sendcheck package.zip --output audit.report.json
```

Exit codes: 0 = inventory completed without risk-level finding (warnings may remain); 1 = invalid input/failed command; 2 = risk or incomplete inventory. Exports create new files only.

## Checks

- Candidate sensitive names: .env, private-key extensions, credential/token files, .git, .ssh etc. They are reported by names alone; the scanner skips hashing named-sensitive entries. No content matching or secret extraction.
- Executables and scripts, file and total size, Windows reserved/invalid/ambiguous paths, traversal, long names, case/Unicode/Windows path collisions, duplicated archive names, file/directory conflicts and links.
- Folder files: bounded SHA-256 verification / exact duplicates by hash and length. ZIP: bounded streaming CRC/length validation and SHA-256 duplicate check (no extraction, data discarded).
- ZIP metadata is checked before parsing, with 30,000 entries and 16 MiB central-directory caps, and no ZIP64 or multipart ZIP support. Encrypted or unsupported compression methods and extreme compression ratios are flagged and skipped, not blindly decompressed.
- Folder traversal has depth and entry limits, skips symlinks, Windows reparse points and special files. No system-wide scan.

## Limits and privacy

No network or telemetry. The report includes relative filenames; review them before sharing. Only explicit selected folders or ZIPs are in scope. Names can still contain personal information. Reports are not a guarantee of safe distribution: filename checks cannot discover all secrets or malware, and CRC success does not prove a file is usable by every recipient. Size limits are user-configurable examples, not current service-specific upload policies.

Verification covers standard stored/deflate entries, at most 32 MiB per file (compressed or expanded) and 128 MiB attempted bytes in total, with a 250x compression-ratio ceiling; sensitive entries, encrypted or unsupported files, or entries beyond these limits are not content-verified. Nested archives are not opened. Metadata-only mode does not read member contents at all. Scanning is read-only, not an adversarial filesystem sandbox; don't use it on an actively changing, untrusted directory. No support for RAR/TAR/ZIP64 or self-extracting archives. Use proper antimalware tools for malicious files.

## Tests

```bash
python -m unittest discover -s tests -v
```

Tests build synthetic folders and ZIPs locally (including damaged payload, traversal names and high compression ratio). Current release was verified on Linux CLI, not a live Windows GUI or visual rendering. MIT.
