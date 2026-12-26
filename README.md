# SendCheck 0.2.0
Native Rust migration of a local preflight scanner for folders and ZIPs before sharing. No Python runtime, extraction, execution, deletion, rename, repair, upload or network.

[Русский README](README.ru.md)

    cargo build --release --features gui
    cargo run --features gui -- --gui
    cargo run -- ./folder
    cargo run -- package.zip --max-file-mib 20 --max-total-mib 80
    cargo run -- package.zip --metadata-only --json
    cargo run -- package.zip --output audit.report.json
    cargo test --all-features --locked

Run sendcheck.exe --gui after Windows release build. Native egui window accepts explicit folder/ZIP path and limits, metadata-only mode, background audit/cancellation, severity filters and a new-file-only JSON export. Existing outputs are refused.

Checks candidate sensitive filename patterns, executable types, size thresholds, Windows reserved/invalid/ambiguous paths, traversal, case/Unicode/Windows collisions, duplicate archive names, file/directory conflicts and links. Folder verification hashes bounded ordinary files; named-sensitive entries/descendants are never content-read. Recognized sensitive filename components and descendants are redacted; untrusted absolute archive paths omitted. Relative names can still contain personal information: review reports before sharing. No content matching or secret extraction.

ZIP metadata is parsed locally and bounded before allocation: 30,000 entries, 16 MiB central directory, no ZIP64, multipart or self-extracting preambles. Standard UTF-8/CP437 names. Local header matches central record before reading data; stored/deflate only, CRC/length and SHA-256 duplicate evidence. Per-member 32 MiB compressed/expanded maximum, 128 MiB attempted total, 250x ratio ceiling. Encrypted/unsupported/unsafe/sensitive member names and oversized members are skipped. Nested archives not opened. Metadata-only mode does not read member payloads. Extra/malformed local ZIP structures may be rejected conservatively. No RAR/TAR.

Folder depth 40, entry cap 30,000; links/reparse points, special files and hardlinks not content-read; Windows UNC paths refused. Ordinary ancestors and file state checked; not an adversarial concurrent filesystem sandbox. Use stable local folders. CRC/hash success and filename checks do not prove safety or compatibility or discover all malware/secrets. Limits are user-selected examples, not current upload policies. Failed export can leave a newly created partial file; no uncertain file deleted.

CLI: 0 no risk-level finding and completed inventory; 1 input/error; 2 risk or incomplete inventory. MIT.

**Native 0.2.0 migration**: the prior Python 0.1.0 implementation remains available for rollback. The new build does not use Python at runtime. Windows runtime and visual GUI testing remain unverified.

[Native 0.2.0 source archive](SendCheck-0.2.0-native-source.zip)
