pub mod fileguard;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};
use unicode_casefold::UnicodeCaseFold;
use unicode_normalization::UnicodeNormalization;
const MIB: u64 = 1024 * 1024;
const MAX_ENTRIES: usize = 30000;
const MAX_CENTRAL: u64 = 16 * MIB;
const VERIFY_MEMBER: u64 = 32 * MIB;
const VERIFY_TOTAL: u64 = 128 * MIB;
const MAX_RATIO: u64 = 250;
#[derive(Clone, Copy)]
pub struct Options {
    pub max_file: u64,
    pub max_total: u64,
    pub verify: bool,
    pub max_entries: usize,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            max_file: 25 * MIB,
            max_total: 100 * MIB,
            verify: true,
            max_entries: MAX_ENTRIES,
        }
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub severity: String,
    pub code: String,
    pub path: String,
    pub message: String,
}
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub schema: u8,
    pub kind: String,
    pub files: usize,
    pub bytes: u128,
    pub verified: usize,
    pub verified_bytes: u64,
    pub skipped: usize,
    pub complete: bool,
    pub findings: Vec<Finding>,
    pub warning: String,
}
impl Report {
    fn new(kind: &str) -> Self {
        Self{schema:1,kind:kind.into(),files:0,bytes:0,verified:0,verified_bytes:0,skipped:0,complete:true,findings:vec![],warning:"Local report only. Filename heuristics and bounded integrity checks do not prove safety or compatibility.".into()}
    }
    fn add(&mut self, severity: &str, code: &str, path: &str, msg: &str) {
        self.findings.push(Finding {
            severity: severity.into(),
            code: code.into(),
            path: display(path),
            message: msg.into(),
        })
    }
    pub fn risk(&self) -> bool {
        !self.complete || self.findings.iter().any(|f| f.severity == "risk")
    }
    fn finish(mut self, o: Options) -> Self {
        if self.bytes > o.max_total as u128 {
            self.add(
                "warning",
                "total-size",
                "",
                "Total uncompressed size exceeds selected limit",
            )
        }
        if self.skipped > 0 {
            self.add(
                "info",
                "partial-verification",
                "",
                "Some entries were not content-verified",
            )
        }
        if !self.complete {
            self.add(
                "warning",
                "partial-inventory",
                "",
                "Inventory incomplete; not a clean audit",
            )
        }
        self
    }
}
fn check(c: &AtomicBool) -> Result<(), String> {
    if c.load(Ordering::Relaxed) {
        Err("Audit cancelled".into())
    } else {
        Ok(())
    }
}
fn ext(name: &str) -> &str {
    name.rsplit(['/', '\\'])
        .next()
        .and_then(|x| x.rsplit_once('.'))
        .map(|x| x.1)
        .unwrap_or("")
}
fn sensitive(name: &str) -> bool {
    let n = name.replace('\\', "/").to_lowercase();
    let parts = n.trim_end_matches('/').split('/').collect::<Vec<_>>();
    let base = *parts.last().unwrap_or(&"");
    let dirs = ".ssh .aws .gnupg .azure .kube .git";
    let names="id_rsa id_ed25519 id_ecdsa credentials.json secrets.json token.json auth.json service-account.json cookies.sqlite logins.json .netrc .npmrc .pypirc wallet.dat passwd shadow";
    let keys = "pem key pfx p12 kdbx ppk";
    parts
        .iter()
        .any(|p| dirs.split_whitespace().any(|x| x == *p))
        || base == ".env"
        || base.starts_with(".env.")
        || names.split_whitespace().any(|x| x == base)
        || keys.split_whitespace().any(|x| x == ext(base))
        || base.split(|c: char| !c.is_ascii_alphanumeric()).any(|x| {
            matches!(
                x,
                "password"
                    | "passwords"
                    | "secret"
                    | "secrets"
                    | "credential"
                    | "credentials"
                    | "token"
                    | "tokens"
            )
        })
        || [
            "private-key",
            "private_key",
            "api-key",
            "api_key",
            "apikey",
            "access-token",
            "access_token",
            "github_pat_",
            "ghp_",
            "gho_",
            "ghu_",
            "ghs_",
            "ghr_",
            "sk-",
        ]
        .iter()
        .any(|x| base.contains(x))
        || base.as_bytes().windows(20).any(|w| {
            (w.starts_with(b"akia") || w.starts_with(b"asia"))
                && w.iter().all(u8::is_ascii_alphanumeric)
        })
}
fn display(name: &str) -> String {
    // Never reveal recognized sensitive filename components or untrusted absolute paths.
    if name.starts_with(['/', '\\']) || name.as_bytes().get(1) == Some(&b':') {
        return "[absolute path omitted]".into();
    }
    let normalized = name.replace('\\', "/");
    let mut hidden = false;
    normalized.split('/').map(|p|{
        if hidden{"[private entry]".into()}else if sensitive(p){hidden=true;"[sensitive name]".into()}else{
            p.chars().take(1024).map(|c|if c.is_control()||matches!(c,'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}'){'�'}else{c}).collect::<String>()
        }
    }).collect::<Vec<_>>().join("/").chars().take(1024).collect()
}
fn reserved(p: &str) -> bool {
    let b = p
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_uppercase();
    matches!(
        b.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ["COM", "LPT"].iter().any(|a| {
        b.strip_prefix(*a).is_some_and(|x| {
            matches!(
                x,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    })
}
pub fn path_problems(name: &str) -> Vec<&'static str> {
    let normalized = name.replace('\\', "/");
    let parts = normalized
        .trim_end_matches('/')
        .split('/')
        .collect::<Vec<_>>();
    let mut result = vec![];
    if normalized.starts_with('/') || normalized.as_bytes().get(1) == Some(&b':') {
        result.push("absolute")
    }
    if parts.contains(&"..") {
        result.push("traversal")
    }
    if parts.iter().any(|p| matches!(*p, "" | "." | "..")) {
        result.push("ambiguous-segment")
    }
    if name.contains('\\') {
        result.push("backslash")
    }
    if parts.iter().any(|p| p.ends_with(['.', ' ']) || reserved(p)) {
        result.push("windows-reserved")
    }
    if parts
        .iter()
        .any(|p| p.chars().any(|c| (c as u32) < 32 || "<>:\"|?*".contains(c)))
    {
        result.push("windows-invalid")
    }
    if normalized.encode_utf16().count() > 240
        || parts
            .iter()
            .any(|p| p.encode_utf16().count() > 255 || p.len() > 255)
    {
        result.push("long")
    }
    result
}
fn key(name: &str) -> String {
    name.replace('\\', "/")
        .trim_end_matches('/')
        .split('/')
        .map(|p| {
            p.trim_end_matches(['.', ' '])
                .nfc()
                .collect::<String>()
                .case_fold()
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("/")
}
fn meta(r: &mut Report, name: &str, size: u64, o: Options) {
    r.files += 1;
    r.bytes += size as u128;
    if size > o.max_file {
        r.add(
            "warning",
            "large",
            name,
            "File is larger than selected per-file limit",
        )
    }
    if sensitive(name) {
        r.add(
            "warning",
            "sensitive-name",
            name,
            "Name may indicate private data; contents not inspected",
        )
    }
    if "exe dll msi bat cmd ps1 vbs scr com js jse wsf lnk url app apk jar sh desktop crx"
        .split_whitespace()
        .any(|x| x == ext(&name.to_lowercase()))
    {
        r.add("warning", "executable", name, "Executable or script type")
    }
    let issues = path_problems(name);
    if !issues.is_empty() {
        r.add(
            "risk",
            "path",
            name,
            &format!("Unsafe or nonportable path: {}", issues.join(", ")),
        )
    }
}
fn collision(
    r: &mut Report,
    seen: &mut BTreeMap<String, String>,
    exact: &mut BTreeSet<String>,
    name: &str,
) {
    if !exact.insert(name.to_owned()) {
        r.add("risk", "duplicate-name", name, "Name occurs more than once");
    }
    if let Some(prev) = seen.insert(key(name), name.into()) {
        if prev != name {
            r.add(
                "risk",
                "portable-collision",
                name,
                &format!("Collides with {}", display(&prev)),
            );
        }
    }
}
fn duplicate(
    r: &mut Report,
    hashes: &mut BTreeMap<(u64, String), String>,
    name: &str,
    n: u64,
    digest: String,
) {
    if let Some(previous) = hashes.get(&(n, digest.clone())) {
        r.add(
            "info",
            "same-content",
            name,
            &format!("Same SHA-256 and length as {}", display(previous)),
        )
    } else {
        hashes.insert((n, digest), name.into());
    }
}
fn relative(root: &Path, p: &Path) -> Option<String> {
    Some(
        p.strip_prefix(root)
            .ok()?
            .components()
            .map(|c| c.as_os_str().to_str())
            .collect::<Option<Vec<_>>>()?
            .join("/"),
    )
}
fn folder(
    root: &Path,
    o: Options,
    cancel: &AtomicBool,
    mut progress: impl FnMut(usize, u64),
) -> Result<Report, String> {
    fileguard::ordinary_tree(root)?;
    let mut r = Report::new("folder");
    let mut seen = BTreeMap::new();
    let mut exact = BTreeSet::new();
    let mut hashes = BTreeMap::new();
    let mut stack = vec![(root.to_owned(), 0usize)];
    let mut visited = 0;
    let mut budget = 0;
    let mut buf = vec![0u8; 256 * 1024];
    'folders: while let Some((dir, depth)) = stack.pop() {
        check(cancel)?;
        let rel = relative(root, &dir).unwrap_or_default();
        if depth > 40 {
            r.add("warning", "depth-limit", &rel, "Folder depth limit reached");
            r.complete = false;
            continue;
        }
        let m = fs::symlink_metadata(&dir);
        if m.as_ref()
            .map(|x| fileguard::linked(x) || !x.is_dir())
            .unwrap_or(true)
        {
            r.add(
                "risk",
                "link",
                &rel,
                "Directory unavailable or changed; skipped",
            );
            r.complete = false;
            continue;
        }
        let list = match fs::read_dir(&dir) {
            Ok(x) => x,
            Err(_) => {
                r.add(
                    "warning",
                    "unreadable",
                    &rel,
                    "Directory could not be enumerated",
                );
                r.complete = false;
                continue;
            }
        };
        for e in list {
            check(cancel)?;
            if visited >= o.max_entries {
                r.complete = false;
                break 'folders;
            }
            visited += 1;
            progress(visited, r.verified_bytes);
            let p = match e {
                Ok(e) => e.path(),
                Err(_) => {
                    r.add("warning", "unreadable", &rel, "Entry unavailable");
                    r.complete = false;
                    continue;
                }
            };
            let name = match relative(root, &p) {
                Some(x) => x,
                None => {
                    r.add("risk", "path", &rel, "Non-Unicode name skipped");
                    r.complete = false;
                    continue;
                }
            };
            collision(&mut r, &mut seen, &mut exact, &name);
            let m = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(_) => {
                    r.add("warning", "unreadable", &name, "Metadata unavailable");
                    r.complete = false;
                    continue;
                }
            };
            if fileguard::linked(&m) {
                r.add("risk", "link", &name, "Link or reparse point skipped");
                r.complete = false;
                continue;
            }
            if m.is_dir() {
                if sensitive(&name) {
                    r.add(
                        "warning",
                        "sensitive-folder",
                        &name,
                        "Folder may contain private data or development history",
                    )
                }
                if !path_problems(&name).is_empty() {
                    r.add("risk", "path", &name, "Nonportable directory name")
                }
                stack.push((p, depth + 1));
                continue;
            }
            if !m.is_file() {
                r.add("warning", "special-file", &name, "Nonregular entry skipped");
                r.complete = false;
                continue;
            }
            meta(&mut r, &name, m.len(), o);
            if !o.verify
                || sensitive(&name)
                || m.len() > VERIFY_MEMBER
                || budget + m.len() > VERIFY_TOTAL
            {
                r.skipped += 1;
                continue;
            }
            budget += m.len();
            let verified = (|| -> Result<(u64, String), String> {
                let (mut f, opened) = fileguard::open_regular(&p, VERIFY_MEMBER, true)?;
                if !fileguard::same(&m, &opened) {
                    return Err("File changed".into());
                }
                let mut h = Sha256::new();
                let mut n = 0;
                while n < opened.len() {
                    check(cancel)?;
                    let cap = (opened.len() - n).min(buf.len() as u64) as usize;
                    let count = f.read(&mut buf[..cap]).map_err(|_| "Read failure")?;
                    if count == 0 {
                        return Err("Short read".into());
                    }
                    n += count as u64;
                    h.update(&buf[..count]);
                }
                if !fileguard::unchanged(&p, &f, &opened, n) {
                    return Err("File changed".into());
                }
                Ok((n, format!("{:x}", h.finalize())))
            })();
            check(cancel)?;
            match verified {
                Ok((n, h)) => {
                    r.verified += 1;
                    r.verified_bytes += n;
                    duplicate(&mut r, &mut hashes, &name, n, h)
                }
                Err(_) => {
                    r.skipped += 1;
                    r.add(
                        "warning",
                        "unreadable",
                        &name,
                        "File unreadable, linked or changed",
                    )
                }
            }
        }
    }
    Ok(r.finish(o))
}
fn u16at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
fn u32at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
fn read_at(f: &mut File, offset: u64, n: usize) -> Result<Vec<u8>, String> {
    f.seek(SeekFrom::Start(offset))
        .map_err(|_| "Read failure")?;
    let mut b = vec![0; n];
    f.read_exact(&mut b).map_err(|_| "Short ZIP record")?;
    Ok(b)
}
#[derive(Clone)]
struct Member {
    raw: Vec<u8>,
    name: String,
    flags: u16,
    method: u16,
    crc: u32,
    packed: u64,
    size: u64,
    mode: u32,
    reparse: bool,
    offset: u64,
    directory: bool,
    invalid_encoding: bool,
}
fn decode_name(raw: &[u8], utf8: bool) -> (String, bool) {
    if utf8 {
        match std::str::from_utf8(raw) {
            Ok(s) => (s.into(), false),
            Err(_) => (String::from_utf8_lossy(raw).into_owned(), true),
        }
    } else {
        let high: Vec<char> = CP437.chars().collect();
        (
            raw.iter()
                .map(|&x| {
                    if x < 128 {
                        x as char
                    } else {
                        high[x as usize - 128]
                    }
                })
                .collect(),
            false,
        )
    }
}
fn extra_zip64(extra: &[u8]) -> Result<bool, String> {
    let mut p = 0;
    while p < extra.len() {
        if extra.len() - p < 4 {
            return Err("Malformed ZIP extra field".into());
        }
        let tag = u16at(extra, p);
        let n = u16at(extra, p + 2) as usize;
        p += 4;
        if n > extra.len() - p {
            return Err("Malformed ZIP extra field".into());
        }
        if tag == 1 {
            return Ok(true);
        }
        p += n;
    }
    Ok(false)
}
fn central(f: &mut File, size: u64, limit: usize) -> Result<(Vec<Member>, u64), String> {
    if size < 22 {
        return Err("ZIP end record missing or invalid".into());
    }
    let prefix = read_at(f, 0, 4)?;
    if prefix != b"PK\x03\x04" && prefix != b"PK\x05\x06" {
        return Err("ZIP preamble or self-extracting archive unsupported".into());
    }
    let n = size.min(65557) as usize;
    let tail = read_at(f, size - n as u64, n)?;
    let at = (0..tail.len().saturating_sub(21))
        .rev()
        .find(|&p| {
            tail.get(p..p + 4) == Some(b"PK\x05\x06")
                && p + 22 + u16at(&tail, p + 20) as usize == tail.len()
        })
        .ok_or("ZIP end record missing or invalid")?;
    let b = &tail[at..];
    let count = u16at(b, 10);
    let csize = u32at(b, 12) as u64;
    let offset = u32at(b, 16) as u64;
    if u16at(b, 4) != 0 || u16at(b, 6) != 0 || u16at(b, 8) != count {
        return Err("Multi-volume ZIP unsupported".into());
    }
    if count == 65535 || csize == u32::MAX as u64 || offset == u32::MAX as u64 {
        return Err("ZIP64 unsupported".into());
    }
    if count as usize > limit || csize > MAX_CENTRAL {
        return Err("ZIP metadata exceeds limits".into());
    }
    let eocd = size - n as u64 + at as u64;
    if offset + csize != eocd {
        return Err("ZIP central directory bounds invalid".into());
    }
    let bytes = read_at(f, offset, csize as usize)?;
    let mut pos = 0;
    let mut members = vec![];
    for _ in 0..count {
        if bytes.len() - pos < 46 || &bytes[pos..pos + 4] != b"PK\x01\x02" {
            return Err("Invalid central entry".into());
        }
        let q = &bytes[pos..];
        let flags = u16at(q, 8);
        let method = u16at(q, 10);
        let crc = u32at(q, 16);
        let packed = u32at(q, 20) as u64;
        let size = u32at(q, 24) as u64;
        let names = u16at(q, 28) as usize;
        let extra = u16at(q, 30) as usize;
        let comment = u16at(q, 32) as usize;
        let local = u32at(q, 42) as u64;
        let end = 46 + names + extra + comment;
        if end > q.len()
            || u16at(q, 34) != 0
            || packed == u32::MAX as u64
            || size == u32::MAX as u64
            || local == u32::MAX as u64
            || local >= offset
        {
            return Err("Invalid or ZIP64 central entry".into());
        }
        if extra_zip64(&q[46 + names..46 + names + extra])? {
            return Err("ZIP64 unsupported".into());
        }
        let raw = q[46..46 + names].to_vec();
        let (name, invalid_encoding) = decode_name(&raw, flags & 0x800 != 0);
        let attrs = u32at(q, 38);
        let mode = attrs >> 16;
        let directory = name.ends_with('/');
        members.push(Member {
            raw,
            name,
            flags,
            method,
            crc,
            packed,
            size,
            mode,
            reparse: attrs & 0x400 != 0,
            offset: local,
            directory,
            invalid_encoding,
        });
        pos += end;
    }
    if pos != bytes.len() {
        return Err("Central directory entry count mismatch".into());
    }
    Ok((members, offset))
}
fn hash_reader(
    mut reader: impl Read,
    m: &Member,
    cancel: &AtomicBool,
) -> Result<(u64, String), String> {
    let mut h = Sha256::new();
    let mut crc = crc32fast::Hasher::new();
    let mut buf = vec![0; 256 * 1024];
    let mut n = 0;
    loop {
        check(cancel)?;
        let count = reader.read(&mut buf).map_err(|_| "ZIP data unreadable")?;
        if count == 0 {
            break;
        }
        n += count as u64;
        if n > m.size || n > VERIFY_MEMBER {
            return Err("Expansion limit exceeded".into());
        }
        h.update(&buf[..count]);
        crc.update(&buf[..count]);
    }
    if n != m.size || crc.finalize() != m.crc {
        return Err("CRC or length mismatch".into());
    }
    Ok((n, format!("{:x}", h.finalize())))
}
fn verify_zip(
    f: &mut File,
    m: &Member,
    central_offset: u64,
    cancel: &AtomicBool,
) -> Result<(u64, String), String> {
    if m.offset + 30 > central_offset {
        return Err("Local header outside ZIP data".into());
    }
    let q = read_at(f, m.offset, 30)?;
    if &q[..4] != b"PK\x03\x04" || u16at(&q, 6) != m.flags || u16at(&q, 8) != m.method {
        return Err("Local header mismatch".into());
    }
    let names = u16at(&q, 26) as usize;
    let extra = u16at(&q, 28) as usize;
    let start = m.offset + 30 + (names + extra) as u64;
    if start > central_offset || m.packed > central_offset - start {
        return Err("Member data outside archive".into());
    }
    let body = read_at(f, m.offset + 30, names + extra)?;
    if body[..names] != m.raw || extra_zip64(&body[names..])? {
        return Err("Local name or extra field mismatch".into());
    }
    if m.flags & 8 == 0
        && (u32at(&q, 14) != m.crc
            || u32at(&q, 18) as u64 != m.packed
            || u32at(&q, 22) as u64 != m.size)
    {
        return Err("Local size or CRC mismatch".into());
    }
    f.seek(SeekFrom::Start(start))
        .map_err(|_| "Invalid member offset")?;
    if m.method == 0 {
        if m.packed != m.size {
            return Err("Stored member length mismatch".into());
        }
        hash_reader(f.take(m.packed), m, cancel)
    } else {
        let mut decoder = flate2::read::DeflateDecoder::new(f.take(m.packed));
        let result = hash_reader(&mut decoder, m, cancel)?;
        if decoder.total_in() != m.packed {
            return Err("Compressed member length mismatch".into());
        }
        Ok(result)
    }
}
fn zip_audit(
    path: &Path,
    o: Options,
    cancel: &AtomicBool,
    mut progress: impl FnMut(usize, u64),
) -> Result<Report, String> {
    let (mut f, metadata) = fileguard::open_regular(path, u64::MAX, false)?;
    let mut r = Report::new("zip");
    let (members, central_offset) = match central(&mut f, metadata.len(), o.max_entries) {
        Ok(x) => x,
        Err(e) => {
            r.complete = false;
            r.add("risk", "archive-invalid", "", &e);
            return Ok(r.finish(o));
        }
    };
    let mut seen = BTreeMap::new();
    let mut exact = BTreeSet::new();
    let mut hashes = BTreeMap::new();
    let mut files = BTreeSet::new();
    let mut parents = BTreeSet::new();
    let mut budget = 0;
    for (i, m) in members.iter().enumerate() {
        check(cancel)?;
        progress(i + 1, r.verified_bytes);
        let name = &m.name;
        collision(&mut r, &mut seen, &mut exact, name);
        let k = key(name);
        let parts = k.split('/').collect::<Vec<_>>();
        for j in 1..parts.len() {
            parents.insert(parts[..j].join("/"));
        }
        if name.contains('\0') || m.invalid_encoding {
            r.add(
                "risk",
                "null-name",
                name,
                "NUL or invalid UTF-8 archive name",
            );
        }
        if m.mode & 0xf000 == 0xa000 || m.reparse {
            if !m.directory {
                files.insert(k.clone());
                meta(&mut r, name, m.size, o);
            }
            r.add(
                "risk",
                "zip-link",
                name,
                "Archive entry is a symbolic link; not read",
            );
            r.skipped += 1;
            continue;
        }
        if m.directory {
            parents.insert(k.clone());
            if !path_problems(name).is_empty() {
                r.add("risk", "path", name, "Unsafe directory name")
            }
            if sensitive(name) {
                r.add(
                    "warning",
                    "sensitive-folder",
                    name,
                    "Folder may contain private data",
                )
            }
            continue;
        }
        files.insert(k);
        meta(&mut r, name, m.size, o);
        if m.flags & 1 != 0 || m.flags & 0x40 != 0 {
            r.add("warning", "encrypted", name, "Encrypted entry not verified");
            r.skipped += 1;
            continue;
        }
        if m.size > 0 && (m.packed == 0 || m.size > m.packed.saturating_mul(MAX_RATIO)) {
            r.add(
                "risk",
                "high-ratio",
                name,
                "Compression ratio exceeded safe limit",
            );
            r.skipped += 1;
            continue;
        }
        if !matches!(m.method, 0 | 8) {
            r.add(
                "warning",
                "unsupported-compression",
                name,
                "Unsupported compression method",
            );
            r.skipped += 1;
            continue;
        }
        let charge = m.size.max(m.packed);
        if !o.verify
            || sensitive(name)
            || !path_problems(name).is_empty()
            || name.contains('\0')
            || m.invalid_encoding
            || charge > VERIFY_MEMBER
            || budget + charge > VERIFY_TOTAL
        {
            r.skipped += 1;
            continue;
        }
        budget += charge;
        let v = verify_zip(&mut f, m, central_offset, cancel);
        check(cancel)?;
        match v {
            Ok((n, d)) => {
                r.verified += 1;
                r.verified_bytes += n;
                duplicate(&mut r, &mut hashes, name, n, d)
            }
            Err(_) => {
                r.add(
                    "risk",
                    "crc-or-data-error",
                    name,
                    "ZIP member failed bounded local header/CRC/length verification",
                );
                r.skipped += 1
            }
        }
    }
    for k in files.intersection(&parents) {
        r.add(
            "risk",
            "file-directory-conflict",
            seen.get(k).unwrap_or(k),
            "Member is both file and directory parent",
        )
    }
    if !fileguard::unchanged(path, &f, &metadata, metadata.len()) {
        r.complete = false;
        r.add(
            "risk",
            "archive-invalid",
            "",
            "Archive changed during inspection",
        )
    }
    Ok(r.finish(o))
}
pub fn audit(
    path: &Path,
    o: Options,
    cancel: &AtomicBool,
    progress: impl FnMut(usize, u64),
) -> Result<Report, String> {
    if o.max_file == 0 || o.max_total == 0 || !(1..=MAX_ENTRIES).contains(&o.max_entries) {
        return Err("Invalid scan limits".into());
    }
    if fileguard::remote(path) {
        return Err("Remote paths unsupported".into());
    }
    let m = fs::symlink_metadata(path).map_err(|_| "Selected path unavailable")?;
    if fileguard::linked(&m) {
        return Err("Choose actual folder or ZIP, not link".into());
    }
    if m.is_dir() {
        folder(path, o, cancel, progress)
    } else if m.is_file()
        && path
            .extension()
            .and_then(|x| x.to_str())
            .is_some_and(|x| x.eq_ignore_ascii_case("zip"))
    {
        zip_audit(path, o, cancel, progress)
    } else {
        Err("Choose regular ZIP or folder".into())
    }
}
pub fn save(r: &Report, p: &Path) -> Result<(), String> {
    fileguard::save_new(
        p,
        &serde_json::to_vec_pretty(r).map_err(|_| "Encoding failed")?,
    )
}

const CP437:&str="ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■ ";
