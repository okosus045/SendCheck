import os
import json
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import warnings
import zipfile
from pathlib import Path
from sendcheck.core import audit,Options,path_problems,sensitive,save_new,Cancelled,MIB

class TestSendCheck(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.dir=Path(self.temp.name)
    def tearDown(self): self.temp.cleanup()
    def writezip(self, filename, pairs, compression=zipfile.ZIP_DEFLATED):
        p=self.dir/filename
        with warnings.catch_warnings(), zipfile.ZipFile(p,"w",compression=compression) as z:
            warnings.simplefilter("ignore")
            for name,data in pairs:z.writestr(name,data)
        return p
    def codes(self,r):return {x["code"] for x in r["findings"]}
    def test_folder_clean(self):
        (self.dir/"hello.txt").write_text("hello")
        result=audit(self.dir)
        self.assertTrue(result["complete"])
        self.assertEqual(result["findings"],[])
        self.assertEqual(result["verified"],1)
    def test_folder_duplicates(self):
        (self.dir/"a.txt").write_bytes(b"hello")
        (self.dir/"b.txt").write_bytes(b"hello")
        self.assertIn("same-content",self.codes(audit(self.dir)))
    def test_sensitive_contents_not_output(self):
        (self.dir/".env").write_text("ultra-secret-example")
        result=audit(self.dir)
        self.assertNotIn("ultra-secret-example",json.dumps(result))
        self.assertEqual(result["verified"],0)
        self.assertIn("sensitive-name",self.codes(result))
    def test_size_limits(self):
        (self.dir/"x").write_bytes(b"1234")
        self.assertTrue({"large","total-size"}<=self.codes(audit(self.dir,Options(2,1))))
    def test_metadata_only(self):
        (self.dir/"file").write_bytes(b"abc")
        r=audit(self.dir,Options(verify=False))
        self.assertEqual(r["verified"],0);self.assertEqual(r["skipped"],1)
    def test_folder_entry_limit(self):
        for i in range(3):(self.dir/str(i)).write_text("x")
        self.assertFalse(audit(self.dir,Options(max_entries=2))["complete"])
    def test_folder_symlink(self):
        try:(self.dir/"link").symlink_to(self.dir.parent,target_is_directory=True)
        except (OSError,NotImplementedError):self.skipTest("symlinks unsupported")
        result=audit(self.dir)
        self.assertIn("link",self.codes(result));self.assertEqual(result["files"],0)
    def test_zip_good(self):
        p=self.writezip("a.zip",[("hello.txt",b"hello")])
        r=audit(p);self.assertTrue(r["complete"]);self.assertEqual(r["findings"],[])
        self.assertEqual(r["verified"],1)
    def test_zip_traversal(self):
        p=self.writezip("a.zip",[("../escape.txt",b"safe synthetic"),("/absolute",b"x"),("C:\\bad",b"x")])
        r=audit(p)
        self.assertIn("path",self.codes(r));self.assertFalse((self.dir.parent/"escape.txt").exists())
        self.assertEqual(r["verified"],0)
    def test_zip_duplicate_name_collision(self):
        p=self.writezip("a.zip",[("x.txt",b"1"),("x.txt",b"2"),("X.TXT",b"3")])
        r=audit(p)
        self.assertTrue({"duplicate-name","portable-collision"}<=self.codes(r))
    def test_zip_file_directory_conflict(self):
        p=self.writezip("a.zip",[("x",b"1"),("x/file",b"2")])
        self.assertIn("file-directory-conflict",self.codes(audit(p)))
    def test_zip_crc_error(self):
        p=self.writezip("a.zip",[("x.txt",b"known content")],zipfile.ZIP_STORED)
        data=bytearray(p.read_bytes())
        pos=data.find(b"known content");self.assertGreater(pos,0)
        data[pos]^=1;p.write_bytes(data)
        self.assertIn("crc-or-data-error",self.codes(audit(p)))
    def test_zip_ratio_bounded(self):
        p=self.writezip("a.zip",[("x",b"0"*MIB)])
        r=audit(p);self.assertIn("high-ratio",self.codes(r));self.assertEqual(r["verified"],0)
    def test_zip_bad_eocd(self):
        p=self.dir/"a.zip";p.write_bytes(b"PK nonsense")
        self.assertFalse(audit(p)["complete"])
    def test_zip_metadata_limit(self):
        p=self.writezip("a.zip",[("x",b"1"),("y",b"2")])
        self.assertFalse(audit(p,Options(max_entries=1))["complete"])
    def test_zip_symlink(self):
        p=self.dir/"a.zip";i=zipfile.ZipInfo("link");i.create_system=3;i.external_attr=(stat.S_IFLNK|0o777)<<16
        with zipfile.ZipFile(p,"w") as z:z.writestr(i,b"../outside")
        r=audit(p);self.assertIn("zip-link",self.codes(r));self.assertEqual(r["verified"],0)
    def test_zip_duplicates_verified(self):
        p=self.writezip("a.zip",[("x",b"abc"),("y",b"abc")])
        self.assertIn("same-content",self.codes(audit(p)))
    def test_windows_path_names(self):
        for x in ("CON.txt","foo:bar","file. ","../x","C:/file","a\\b"):
            self.assertTrue(path_problems(x),x)
        self.assertEqual(path_problems("normal/hello.txt"),[])
    def test_private_examples(self):
        for x in (".env",".ssh/id_rsa","credentials.json","folder/private-key.txt","test.pfx"):
            self.assertTrue(sensitive(x),x)
        self.assertFalse(sensitive("sample.txt"))
    def test_cancel(self):
        (self.dir/"x").write_text("x")
        e=threading.Event();e.set()
        with self.assertRaises(Cancelled):audit(self.dir,event=e)
    def test_report_no_overwrite(self):
        r=audit(self.dir);p=self.dir/"report.json"
        save_new(r,p)
        orig=p.read_bytes()
        with self.assertRaises(FileExistsError):save_new(r,p)
        self.assertEqual(orig,p.read_bytes())
    def test_cli(self):
        (self.dir/"x.txt").write_text("hello")
        r=subprocess.run([sys.executable,"-m","sendcheck",str(self.dir),"--json"],capture_output=True,text=True,cwd=Path(__file__).resolve().parents[1])
        self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(json.loads(r.stdout)["files"],1)
if __name__=="__main__":unittest.main()
