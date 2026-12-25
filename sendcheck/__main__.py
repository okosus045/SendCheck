from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from . import __version__
from .core import Options,audit,render,save_new,MIB
def main(argv=None):
    p=argparse.ArgumentParser(description="SendCheck — read-only pre-share audit")
    p.add_argument("--version",action="version",version=__version__)
    p.add_argument("target",type=Path,help="User-selected folder or ZIP")
    p.add_argument("--max-file-mib",type=int,default=25)
    p.add_argument("--max-total-mib",type=int,default=100)
    p.add_argument("--metadata-only",action="store_true",help="Never read entry contents")
    p.add_argument("--json",action="store_true")
    p.add_argument("--output",type=Path,help="Create a new local JSON report")
    args=p.parse_args(argv)
    try:
        if args.output and args.output.exists():raise FileExistsError("Output exists; choose a different path")
        result=audit(args.target,Options(args.max_file_mib*MIB,args.max_total_mib*MIB,not args.metadata_only))
        if args.output:save_new(result,args.output)
        print(json.dumps(result,ensure_ascii=False,indent=2) if args.json else render(result),end="\n" if args.json else "")
        return 2 if not result["complete"] or any(x["severity"]=="risk" for x in result["findings"]) else 0
    except (OSError,RuntimeError,ValueError) as exc:
        print(f"SendCheck: {exc}",file=sys.stderr)
        return 1
if __name__=="__main__":raise SystemExit(main())
