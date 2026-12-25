"""Read-only folder and ZIP preflight; never extract or run content."""
from __future__ import annotations

import hashlib
import json
import ntpath
import os
import re
import stat
import struct
import threading
import unicodedata
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MIB=1024**2
MAX_ENTRIES=30_000
MAX_DEPTH=40
MAX_CENTRAL=16*MIB
VERIFY_MEMBER=32*MIB
VERIFY_TOTAL=128*MIB
MAX_RATIO=250
CHUNK=256*1024
RESERVED=re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\..*)?$",re.I)
EXEC_EXT={".exe",".dll",".msi",".bat",".cmd",".ps1",".vbs",".scr",".com",".js",".jse",".wsf",".lnk",".url",".app",".apk",".jar",".sh",".desktop",".crx"}
KEY_EXT={".pem",".key",".pfx",".p12",".kdbx",".ppk"}
SENSITIVE_NAMES={"id_rsa","id_ed25519","id_ecdsa","credentials.json","secrets.json","token.json","auth.json","service-account.json","cookies.sqlite","logins.json",".netrc",".npmrc",".pypirc","wallet.dat","passwd","shadow"}
SENSITIVE_PARTS={".ssh",".aws",".gnupg",".azure",".kube",".git"}

class Cancelled(RuntimeError):
    pass

def cancelled(event: threading.Event | None):
    if event is not None and event.is_set():
        raise Cancelled("Audit cancelled")

def tidy(text: str, limit: int=1024)->str:
    return "".join(ch if ch.isprintable() else "�" for ch in text[:limit])

def suffix(path:str)->str:
    return Path(path.replace("\\","/")).suffix.lower()

def sensitive(path:str)->bool:
    parts=path.replace("\\","/").lower().split("/")
    name=parts[-1]
    return (any(p in SENSITIVE_PARTS for p in parts)
            or name==".env" or name.startswith(".env.")
            or name in SENSITIVE_NAMES or suffix(path) in KEY_EXT
            or bool(re.search(r"(?:^|[_. -])(passwords?|secrets?|credentials?|private[-_ ]key|api[-_ ]key|access[-_ ]token)(?:[_. -]|$)",name)))

def path_problems(name:str)->list[str]:
    path=name.replace("\\","/")
    drive,_=ntpath.splitdrive(name)
    issues=[]
    if drive or path.startswith("/") or re.match(r"^[A-Za-z]:",path):
        issues.append("absolute")
    parts=path.rstrip("/").split("/")
    if any(p==".." for p in parts):
        issues.append("traversal")
    if any(p in {"",".",".."} for p in parts):
        issues.append("ambiguous-segment")
    if "\\" in name:
        issues.append("backslash")
    if any(p.endswith((".", " ")) or RESERVED.match(p) for p in parts):
        issues.append("windows-reserved")
    if any(any(ch in '<>:"|?*' or ord(ch)<32 for ch in p) for p in parts):
        issues.append("windows-invalid")
    if len(path)>240 or any(len(p)>255 for p in parts):
        issues.append("long")
    return issues

def portable_key(name:str)->str:
    parts=name.replace("\\","/").rstrip("/").split("/")
    return "/".join(unicodedata.normalize("NFC",p).casefold().rstrip(". ") for p in parts)

def reparse(st:os.stat_result)->bool:
    return bool(getattr(st,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400))

@dataclass(frozen=True)
class Options:
    max_file:int=25*MIB
    max_total:int=100*MIB
    verify:bool=True
    max_entries:int=MAX_ENTRIES
    def __post_init__(self):
        if self.max_file<=0 or self.max_total<=0 or not 1<=self.max_entries<=MAX_ENTRIES:
            raise ValueError("Invalid size/entry limits")

@dataclass
class Report:
    kind:str
    files:int=0
    bytes:int=0
    verified:int=0
    verified_bytes:int=0
    skipped:int=0
    findings:list[dict[str,Any]]=field(default_factory=list)
    complete:bool=True
    def add(self,severity:str,code:str,path:str,message:str):
        self.findings.append({"severity":severity,"code":code,"path":tidy(path),"message":message})
    def obj(self)->dict[str,Any]:
        return {"schema":1,"kind":self.kind,"files":self.files,"bytes":self.bytes,
                "verified":self.verified,"verified_bytes":self.verified_bytes,"skipped":self.skipped,
                "complete":self.complete,"findings":self.findings,
                "warning":"Local report only. Filename heuristics and bounded integrity checks are not a guarantee of safety or compatibility."}

def check_meta(report:Report,name:str,size:int,options:Options):
    report.files+=1;report.bytes+=size
    if size>options.max_file:
        report.add("warning","large",name,"File is larger than the chosen per-file limit.")
    if sensitive(name):
        report.add("warning","sensitive-name",name,"Name may indicate private data. Contents were not inspected.")
    if suffix(name) in EXEC_EXT:
        report.add("warning","executable",name,"Executable or script type; recipient should know what it is before opening.")
    problems=path_problems(name)
    if problems:
        report.add("risk","path",name,"Unsafe or non-portable path: "+", ".join(problems))

def record_collision(report:Report,seen:dict[str,str],name:str):
    key=portable_key(name)
    previous=seen.get(key)
    if previous is not None and previous!=name:
        report.add("risk","portable-collision",name,"Portable path collides with: "+tidy(previous))
    elif previous==name:
        report.add("risk","duplicate-name",name,"Name occurs more than once.")
    seen[key]=name

def record_duplicate(report:Report,hashes:dict[tuple[int,str],str],name:str,size:int,digest:str):
    key=(size,digest)
    if key in hashes:
        report.add("info","same-content",name,"Same SHA-256 and length as: "+tidy(hashes[key]))
    else: hashes[key]=name

def finish(report:Report,options:Options)->dict[str,Any]:
    if report.bytes>options.max_total:
        report.add("warning","total-size","", "Total uncompressed file size exceeds the selected limit.")
    if report.skipped:
        report.add("info","partial-verification","","Some entries were not content-verified; see limits and findings.")
    if not report.complete:
        report.add("warning","partial-inventory","","Inventory is incomplete. Do not treat this report as a clean audit.")
    return report.obj()

def folder_audit(root:Path,options:Options,event:threading.Event|None=None)->dict[str,Any]:
    result=Report("folder")
    seen:dict[str,str]={};hashes:dict[tuple[int,str],str]={}
    pending:list[tuple[Path,int]]=[(root,0)]
    visited=0
    budget_used=0
    while pending:
        cancelled(event)
        directory,depth=pending.pop()
        if depth>MAX_DEPTH:
            result.add("warning","depth-limit",directory.relative_to(root).as_posix(),"Folder depth limit reached.")
            result.complete=False;continue
        try:
            dst=directory.lstat()
            if stat.S_ISLNK(dst.st_mode) or reparse(dst):
                result.add("risk","link",directory.relative_to(root).as_posix(),"Symbolic link or reparse point skipped.")
                result.complete=False;continue
            with os.scandir(directory) as entries:
                for entry in entries:
                    cancelled(event)
                    if visited>=options.max_entries:
                        result.complete=False
                        return finish(result,options)
                    visited+=1
                    file=Path(entry.path);name=file.relative_to(root).as_posix()
                    try:
                        s=entry.stat(follow_symlinks=False)
                    except OSError:
                        result.add("warning","unreadable",name,"File metadata unavailable.")
                        result.complete=False;continue
                    record_collision(result,seen,name)
                    if stat.S_ISLNK(s.st_mode) or reparse(s):
                        result.add("risk","link",name,"Symbolic link or reparse point not followed.")
                        result.complete=False;continue
                    if stat.S_ISDIR(s.st_mode):
                        if sensitive(name+"/"):
                            result.add("warning","sensitive-folder",name,"Folder may contain private data or development history.")
                        if path_problems(name):
                            result.add("risk","path",name,"Non-portable directory name.")
                        pending.append((file,depth+1));continue
                    if not stat.S_ISREG(s.st_mode):
                        result.add("warning","special-file",name,"Non-regular entry skipped.")
                        result.complete=False;continue
                    check_meta(result,name,s.st_size,options)
                    if (not options.verify or sensitive(name) or s.st_size>VERIFY_MEMBER or
                        budget_used+s.st_size>VERIFY_TOTAL):
                        result.skipped+=1;continue
                    budget_used+=s.st_size  # charge even if verification fails
                    try:
                        # O_NOFOLLOW is supported on Unix. On Windows check file metadata again
                        # and never intentionally traverse reparse points.
                        flags=os.O_RDONLY | getattr(os,"O_BINARY",0) | getattr(os,"O_NOFOLLOW",0)
                        fd=os.open(file,flags)
                        with os.fdopen(fd,"rb") as stream:
                            fst=os.fstat(stream.fileno())
                            if (not stat.S_ISREG(fst.st_mode) or reparse(fst) or
                                (fst.st_dev,fst.st_ino)!=(s.st_dev,s.st_ino)):
                                raise OSError("file changed before verification")
                            digest=hashlib.sha256();count=0
                            while True:
                                cancelled(event)
                                block=stream.read(CHUNK)
                                if not block: break
                                count+=len(block)
                                if count>s.st_size or result.verified_bytes+count>VERIFY_TOTAL:
                                    raise OSError("file grew during verification")
                                digest.update(block)
                            end=os.fstat(stream.fileno())
                            if count!=s.st_size or end.st_mtime_ns!=s.st_mtime_ns:
                                raise OSError("file changed during verification")
                        result.verified+=1;result.verified_bytes+=count
                        record_duplicate(result,hashes,name,count,digest.hexdigest())
                    except OSError:
                        result.skipped+=1
                        result.add("warning","unreadable",name,"File unreadable or changed during check.")
        except OSError:
            result.add("warning","unreadable",directory.relative_to(root).as_posix(),"Directory could not be enumerated.")
            result.complete=False
    return finish(result,options)

def safe_zip_bounds(path:Path,options:Options)->None:
    """Bound ZIP central directory before zipfile allocates/parses entries.
    ZIP64 and multi-volume ZIP are intentionally not supported in this release.
    """
    size=path.stat().st_size
    with path.open("rb") as fh:
        n=min(size,65557)
        fh.seek(size-n)
        tail=fh.read(n)
    pos=tail.rfind(b"PK\x05\x06")
    while pos>=0:
        if len(tail)-pos>=22:
            sig,disk,central_disk,on_disk,count,csize,offset,comment=struct.unpack_from("<4s4H2LH",tail,pos)
            if pos+22+comment==len(tail):
                if disk or central_disk or on_disk!=count:
                    raise ValueError("Multi-volume ZIP is unsupported")
                if count==65535 or csize==0xffffffff or offset==0xffffffff:
                    raise ValueError("ZIP64 is unsupported")
                if count>options.max_entries or csize>MAX_CENTRAL:
                    raise ValueError("ZIP metadata exceeds safe audit limits")
                eocd=size-n+pos
                if offset+csize!=eocd or offset>size:
                    raise ValueError("ZIP central directory bounds invalid or unsupported")
                return
        pos=tail.rfind(b"PK\x05\x06",0,pos)
    raise ValueError("ZIP end record missing or invalid")

def zip_audit(path:Path,options:Options,event:threading.Event|None=None)->dict[str,Any]:
    result=Report("zip")
    seen:dict[str,str]={};hashes:dict[tuple[int,str],str]={}
    budget_used=0
    try:
        safe_zip_bounds(path,options)
        with zipfile.ZipFile(path,"r",allowZip64=False) as archive:
            members=archive.infolist()
            if len(members)>options.max_entries:
                raise ValueError("Too many members")
            files:set[str]=set();parents:set[str]=set()
            for item in members:
                cancelled(event)
                name=item.orig_filename
                record_collision(result,seen,name)
                key=portable_key(name)
                for idx in range(1,len(key.split("/"))):
                    parents.add("/".join(key.split("/")[:idx]))
                if item.is_dir():
                    if path_problems(name):
                        result.add("risk","path",name,"Unsafe or non-portable directory path.")
                    if sensitive(name):
                        result.add("warning","sensitive-folder",name,"Folder may contain private data.")
                    continue
                files.add(key)
                check_meta(result,name,item.file_size,options)
                if "\x00" in name:
                    result.add("risk","null-name",name,"NUL in ZIP name.")
                mode=(item.external_attr>>16)&0xFFFF
                if stat.S_ISLNK(mode):
                    result.add("risk","zip-link",name,"Archive entry is a symbolic link; not read or extracted.")
                    result.skipped+=1;continue
                if item.flag_bits&1:
                    result.add("warning","encrypted",name,"Encrypted entry could not be verified.")
                    result.skipped+=1;continue
                if item.file_size>0 and (item.compress_size==0 or item.file_size/max(1,item.compress_size)>MAX_RATIO):
                    result.add("risk","high-ratio",name,"Compression ratio exceeded the safe verification limit. Could be highly compressible data or a ZIP bomb.")
                    result.skipped+=1;continue
                if item.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):
                    result.add("warning","unsupported-compression",name,"Compression method is not in the bounded verification allowlist.")
                    result.skipped+=1;continue
                if (not options.verify or sensitive(name) or path_problems(name) or "\x00" in name
                    or max(item.file_size,item.compress_size)>VERIFY_MEMBER
                    or budget_used+max(item.file_size,item.compress_size)>VERIFY_TOTAL):
                    result.skipped+=1;continue
                budget_used+=max(item.file_size,item.compress_size)  # charge failures too
                count=0;digest=hashlib.sha256()
                try:
                    with archive.open(item,"r") as stream:
                        while True:
                            cancelled(event)
                            data=stream.read(CHUNK)
                            if not data: break
                            count+=len(data)
                            if count>item.file_size or count>VERIFY_MEMBER or result.verified_bytes+count>VERIFY_TOTAL:
                                raise ValueError("Expansion limit exceeded")
                            digest.update(data)
                    if count!=item.file_size:
                        raise ValueError("Length mismatch")
                    result.verified+=1;result.verified_bytes+=count
                    record_duplicate(result,hashes,name,count,digest.hexdigest())
                except (zipfile.BadZipFile,RuntimeError,OSError,EOFError,ValueError,zlib.error) as exc:
                    if isinstance(exc,Cancelled): raise
                    result.add("risk","crc-or-data-error",name,"ZIP member failed bounded CRC/length verification.")
                    result.skipped+=1
            for key in sorted(files & parents):
                result.add("risk","file-directory-conflict",seen.get(key,key),"An archive member is both a file and directory parent.")
    except (OSError,ValueError,RuntimeError,zipfile.BadZipFile,EOFError) as exc:
        if isinstance(exc,Cancelled): raise
        result.complete=False
        result.add("risk","archive-invalid","","ZIP metadata could not be safely parsed: "+(tidy(str(exc),200) if isinstance(exc,ValueError) else type(exc).__name__))
    return finish(result,options)

def audit(selected:Path,options:Options|None=None,event:threading.Event|None=None)->dict[str,Any]:
    options=options or Options()
    s=selected.lstat()
    if stat.S_ISLNK(s.st_mode) or reparse(s):
        raise ValueError("Select the actual folder/ZIP, not a symbolic link or reparse point.")
    if stat.S_ISDIR(s.st_mode):
        return folder_audit(selected,options,event)
    if stat.S_ISREG(s.st_mode) and selected.suffix.lower()==".zip":
        return zip_audit(selected,options,event)
    raise ValueError("Choose a regular ZIP file or folder.")

def save_new(report:dict[str,Any],path:Path):
    content=json.dumps(report,ensure_ascii=False,indent=2,allow_nan=False)+"\n"
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    try:
        with os.fdopen(fd,"w",encoding="utf-8",newline="\n") as f:f.write(content)
    except BaseException:
        path.unlink(missing_ok=True)
        raise

def render(report:dict[str,Any])->str:
    levels={l:sum(f["severity"]==l for f in report["findings"]) for l in ("risk","warning","info")}
    lines=[f"SendCheck • {report['kind']} — {'complete' if report['complete'] else 'PARTIAL'}",
           f"Files: {report['files']} | Size: {report['bytes']/MIB:.2f} MiB | Verified: {report['verified']} | Skipped: {report['skipped']}",
           f"Risks: {levels['risk']} | Warnings: {levels['warning']} | Info: {levels['info']}"]
    for row in report["findings"]:
        lines.append(f"[{row['severity'].upper()}] {row['code']} | {row['path'] or '—'} | {row['message']}")
    lines.append(report["warning"])
    return "\n".join(lines)+"\n"
