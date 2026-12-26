use sendcheck::{audit, Options, Report};
use std::{fs, io::Write, path::PathBuf, process::Command, sync::atomic::AtomicBool};
fn temp() -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "sendcheck-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::create_dir_all(&p);
    if cfg!(windows) {
        p
    } else {
        p.canonicalize().unwrap()
    }
}
fn put16(v: &mut Vec<u8>, n: u16) {
    v.extend(n.to_le_bytes())
}
fn put32(v: &mut Vec<u8>, n: u32) {
    v.extend(n.to_le_bytes())
}
struct Item<'a> {
    name: &'a [u8],
    data: &'a [u8],
    method: u16,
    flags: u16,
    mode: u32,
    corrupt: bool,
}
fn item<'a>(name: &'a [u8], data: &'a [u8]) -> Item<'a> {
    Item {
        name,
        data,
        method: 0,
        flags: 0x800,
        mode: 0,
        corrupt: false,
    }
}
fn zip(items: &[Item]) -> Vec<u8> {
    let mut out = vec![];
    let mut central = vec![];
    for i in items {
        let offset = out.len() as u32;
        let crc = crc32fast::hash(i.data);
        let mut packed = if i.method == 8 {
            let mut e = flate2::write::DeflateEncoder::new(vec![], flate2::Compression::default());
            e.write_all(i.data).unwrap();
            e.finish().unwrap()
        } else {
            i.data.to_vec()
        };
        if i.corrupt && !packed.is_empty() {
            packed[0] ^= 1
        }
        out.extend(b"PK\x03\x04");
        put16(&mut out, 20);
        put16(&mut out, i.flags);
        put16(&mut out, i.method);
        put16(&mut out, 0);
        put16(&mut out, 0);
        put32(&mut out, crc);
        put32(&mut out, packed.len() as u32);
        put32(&mut out, i.data.len() as u32);
        put16(&mut out, i.name.len() as u16);
        put16(&mut out, 0);
        out.extend(i.name);
        out.extend(&packed);
        central.extend(b"PK\x01\x02");
        put16(&mut central, 0x0314);
        put16(&mut central, 20);
        put16(&mut central, i.flags);
        put16(&mut central, i.method);
        put16(&mut central, 0);
        put16(&mut central, 0);
        put32(&mut central, crc);
        put32(&mut central, packed.len() as u32);
        put32(&mut central, i.data.len() as u32);
        put16(&mut central, i.name.len() as u16);
        put16(&mut central, 0);
        put16(&mut central, 0);
        put16(&mut central, 0);
        put16(&mut central, 0);
        put32(&mut central, i.mode << 16);
        put32(&mut central, offset);
        central.extend(i.name);
    }
    let off = out.len() as u32;
    let size = central.len() as u32;
    out.extend(central);
    out.extend(b"PK\x05\x06");
    put16(&mut out, 0);
    put16(&mut out, 0);
    put16(&mut out, items.len() as u16);
    put16(&mut out, items.len() as u16);
    put32(&mut out, size);
    put32(&mut out, off);
    put16(&mut out, 0);
    out
}
fn scan(p: &std::path::Path, o: Options) -> Report {
    audit(p, o, &AtomicBool::new(false), |_, _| {}).unwrap()
}
fn has(r: &Report, k: &str) -> bool {
    r.findings.iter().any(|f| f.code == k)
}
#[test]
fn stored_deflate_duplicate() {
    let p = temp();
    let f = p.join("a.zip");
    let mut d = item(b"other.txt", b"fixture");
    d.method = 8;
    fs::write(&f, zip(&[item(b"file.txt", b"fixture"), d])).unwrap();
    let r = scan(&f, Options::default());
    assert_eq!(r.verified, 2, "{:#?}", r.findings);
    assert!(has(&r, "same-content"));
    assert!(!r.risk());
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn corrupted_crc() {
    let p = temp();
    let f = p.join("bad.zip");
    let mut i = item(b"file.txt", b"fixture");
    i.corrupt = true;
    fs::write(&f, zip(&[i])).unwrap();
    let r = scan(&f, Options::default());
    assert!(has(&r, "crc-or-data-error"));
    assert!(r.risk());
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn traversal_collision() {
    let p = temp();
    let f = p.join("a.zip");
    fs::write(
        &f,
        zip(&[
            item(b"../escape.txt", b"x"),
            item(b"A.txt", b"x"),
            item(b"a.txt", b"y"),
            item(b"A.txt", b"z"),
            item(b"parent", b"x"),
            item(b"parent/child", b"x"),
        ]),
    )
    .unwrap();
    let r = scan(&f, Options::default());
    for k in [
        "path",
        "portable-collision",
        "duplicate-name",
        "file-directory-conflict",
    ] {
        assert!(has(&r, k), "{k}");
    }
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn sensitive_redacted() {
    let p = temp();
    let f = p.join("a.zip");
    fs::write(
        &f,
        zip(&[
            item(b"ghp_FIXTURE_ONLY.txt", b"private"),
            item(b".git/PRIVATE_CHILD", b"hidden"),
        ]),
    )
    .unwrap();
    let r = scan(&f, Options::default());
    assert_eq!(r.verified, 0);
    assert_eq!(r.skipped, 2);
    let j = serde_json::to_string(&r).unwrap();
    assert!(!j.contains("FIXTURE_ONLY"));
    assert!(!j.contains("PRIVATE_CHILD"));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn metadata_only() {
    let p = temp();
    let f = p.join("a.zip");
    let mut i = item(b"file", b"fixture");
    i.corrupt = true;
    fs::write(&f, zip(&[i])).unwrap();
    let r = scan(
        &f,
        Options {
            verify: false,
            ..Default::default()
        },
    );
    assert_eq!(r.verified, 0);
    assert!(!has(&r, "crc-or-data-error"));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn high_ratio() {
    let p = temp();
    let f = p.join("a.zip");
    let bytes = vec![0u8; 100000];
    let mut i = item(b"heavy", &bytes);
    i.method = 8;
    fs::write(&f, zip(&[i])).unwrap();
    let r = scan(&f, Options::default());
    assert!(has(&r, "high-ratio"));
    assert_eq!(r.verified, 0);
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn encryption_link_unsupported() {
    let p = temp();
    let f = p.join("a.zip");
    let mut link = item(b"link", b"x");
    link.mode = 0xa000;
    let mut encrypted = item(b"encrypted", b"x");
    encrypted.flags |= 1;
    let mut unsupported = item(b"unsupported", b"x");
    unsupported.method = 12;
    fs::write(&f, zip(&[link, encrypted, unsupported])).unwrap();
    let r = scan(&f, Options::default());
    for k in ["zip-link", "encrypted", "unsupported-compression"] {
        assert!(has(&r, k), "{k}");
    }
    assert_eq!(r.verified, 0);
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn archive_bounds() {
    let p = temp();
    let f = p.join("a.zip");
    let mut data = zip(&[item(b"a", b"x")]);
    let len = data.len();
    data[len - 12..len - 10].copy_from_slice(&u16::MAX.to_le_bytes());
    fs::write(&f, data).unwrap();
    assert!(has(&scan(&f, Options::default()), "archive-invalid"));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn cli_export() {
    let p = temp();
    let folder = p.join("folder");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("fixture.txt"), b"FIXTURE_SECRET_CONTENT").unwrap();
    let out = p.join("report.json");
    let r = Command::new(env!("CARGO_BIN_EXE_sendcheck"))
        .args([
            folder.to_str().unwrap(),
            "--json",
            "--output",
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(r.status.success(), "{:?}", r.stderr);
    let j = fs::read_to_string(&out).unwrap();
    assert!(!j.contains("FIXTURE_SECRET_CONTENT"));
    assert!(!j.contains(p.to_str().unwrap()));
    let r = Command::new(env!("CARGO_BIN_EXE_sendcheck"))
        .args([folder.to_str().unwrap(), "--output", out.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(1));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn folder_bounds_cancel() {
    let p = temp();
    fs::write(p.join("a.txt"), b"x").unwrap();
    fs::write(p.join("b.txt"), b"x").unwrap();
    let r = scan(
        &p,
        Options {
            max_entries: 1,
            ..Default::default()
        },
    );
    assert!(!r.complete);
    assert!(audit(&p, Options::default(), &AtomicBool::new(true), |_, _| {}).is_err());
    fs::remove_dir_all(p).unwrap();
}
#[cfg(unix)]
#[test]
fn folder_link() {
    let p = temp();
    fs::write(p.join("a"), b"x").unwrap();
    std::os::unix::fs::symlink(p.join("a"), p.join("link")).unwrap();
    let r = scan(&p, Options::default());
    assert!(!r.complete);
    assert!(has(&r, "link"));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn folder_duplicates_limits() {
    let p = temp();
    fs::write(p.join("a.txt"), b"fixture").unwrap();
    fs::write(p.join("b.txt"), b"fixture").unwrap();
    let r = scan(
        &p,
        Options {
            max_file: 2,
            max_total: 3,
            ..Default::default()
        },
    );
    assert_eq!(r.verified, 2);
    for k in ["same-content", "large", "total-size"] {
        assert!(has(&r, k));
    }
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn folder_metadata_and_secrets() {
    let p = temp();
    fs::write(p.join("a.txt"), b"x").unwrap();
    fs::write(p.join(".env"), b"FIXTURE_SECRET_CONTENT").unwrap();
    let r = scan(&p, Options::default());
    assert_eq!(r.verified, 1);
    assert!(has(&r, "sensitive-name"));
    let j = serde_json::to_string(&r).unwrap();
    assert!(!j.contains("FIXTURE_SECRET_CONTENT"));
    let r = scan(
        &p,
        Options {
            verify: false,
            ..Default::default()
        },
    );
    assert_eq!(r.verified, 0);
    assert_eq!(r.skipped, 2);
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn malformed_archive() {
    let p = temp();
    let f = p.join("a.zip");
    fs::write(&f, b"PK nonsense").unwrap();
    assert!(!scan(&f, Options::default()).complete);
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn archive_count_limit() {
    let p = temp();
    let f = p.join("a.zip");
    fs::write(&f, zip(&[item(b"a", b"x"), item(b"b", b"x")])).unwrap();
    let r = scan(
        &f,
        Options {
            max_entries: 1,
            ..Default::default()
        },
    );
    assert!(!r.complete);
    assert_eq!(r.verified, 0);
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn path_examples() {
    for v in ["CON.txt", "foo:bar", "file. ", "../x", "C:/file", "a\\b"] {
        assert!(!sendcheck::path_problems(v).is_empty());
    }
    assert!(sendcheck::path_problems("normal/hello.txt").is_empty());
}
#[test]
fn absolute_redaction() {
    let p = temp();
    let f = p.join("a.zip");
    fs::write(
        &f,
        zip(&[
            item(b"/FIXTURE_PRIVATE/file", b"x"),
            item(b"C:\\FIXTURE_PRIVATE", b"x"),
        ]),
    )
    .unwrap();
    let r = scan(&f, Options::default());
    assert_eq!(r.verified, 0);
    assert!(!serde_json::to_string(&r)
        .unwrap()
        .contains("FIXTURE_PRIVATE"));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn explicit_directory_conflict() {
    let p = temp();
    let f = p.join("a.zip");
    fs::write(&f, zip(&[item(b"same", b"x"), item(b"same/", b"")])).unwrap();
    assert!(has(
        &scan(&f, Options::default()),
        "file-directory-conflict"
    ));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn local_header_mismatch() {
    let p = temp();
    let f = p.join("a.zip");
    let mut data = zip(&[item(b"file.txt", b"x")]);
    data[30] = b'X';
    fs::write(&f, data).unwrap();
    assert!(has(&scan(&f, Options::default()), "crc-or-data-error"));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn preamble_rejected() {
    let p = temp();
    let f = p.join("a.zip");
    let prefix = b"synthetic";
    let mut data = prefix.to_vec();
    let mut z = zip(&[item(b"file", b"x")]);
    let central = z.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let eocd = z.len() - 22;
    z[central + 42..central + 46].copy_from_slice(&(prefix.len() as u32).to_le_bytes());
    z[eocd + 16..eocd + 20].copy_from_slice(&((central + prefix.len()) as u32).to_le_bytes());
    data.extend(z);
    fs::write(&f, data).unwrap();
    assert!(has(&scan(&f, Options::default()), "archive-invalid"));
    fs::remove_dir_all(p).unwrap();
}
