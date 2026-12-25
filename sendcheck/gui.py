"""Native desktop frontend for SendCheck."""
from __future__ import annotations
import tkinter as tk
from tkinter import ttk,filedialog,messagebox
from pathlib import Path
import threading
import queue
from .core import Options,audit,render,save_new,Cancelled,MIB

BG,PANEL,TEXT,MUTED,ACCENT,BORDER="#131820","#1a222e","#eef4fb","#95a7be","#2d79dc","#33445b"
class Window:
    def __init__(self,root:tk.Tk):
        self.root=root
        self.report=None
        self.event=None
        self.results=queue.Queue()
        root.title("SendCheck")
        root.geometry("1000x700")
        root.minsize(720,500)
        root.configure(background=BG)
        root.option_add("*Font","{Segoe UI} 10")
        self.target=tk.StringVar()
        self.cap=tk.StringVar(value="25")
        self.total=tk.StringVar(value="100")
        self.verify=tk.BooleanVar(value=True)
        self.status=tk.StringVar(value="Local only  •  Nothing is uploaded or changed")
        self.summary=tk.StringVar(value="NO AUDIT YET")
        self.theme()
        frame=ttk.Frame(root,padding=20);frame.pack(fill="both",expand=True)
        ttk.Label(frame,text="SENDCHECK",style="Kicker.TLabel").pack(anchor="w")
        ttk.Label(frame,text="Know what you're about to share.",style="Title.TLabel").pack(anchor="w",pady=(2,3))
        ttk.Label(frame,text="Choose a folder or ZIP. Check paths, size, sensitive filenames and bounded integrity.",style="Muted.TLabel").pack(anchor="w",pady=(0,15))
        card=ttk.Frame(frame,style="Card.TFrame",padding=(14,12));card.pack(fill="x")
        row=ttk.Frame(card,style="Card.TFrame");row.pack(fill="x",pady=4)
        ttk.Entry(row,textvariable=self.target).pack(side="left",fill="x",expand=True,ipady=4)
        ttk.Button(row,text="Folder…",command=self.folder).pack(side="left",padx=(6,4))
        ttk.Button(row,text="ZIP…",command=self.archive).pack(side="left")
        options=ttk.Frame(card,style="Card.TFrame");options.pack(fill="x",pady=(8,0))
        ttk.Label(options,text="File limit (MiB)",style="Card.TLabel").pack(side="left")
        ttk.Entry(options,textvariable=self.cap,width=7).pack(side="left",padx=(6,14))
        ttk.Label(options,text="Total limit (MiB)",style="Card.TLabel").pack(side="left")
        ttk.Entry(options,textvariable=self.total,width=7).pack(side="left",padx=6)
        ttk.Checkbutton(options,text="Verify bounded data / duplicates",variable=self.verify,style="Card.TCheckbutton").pack(side="right")
        toolbar=ttk.Frame(frame);toolbar.pack(fill="x",pady=(12,15))
        self.start=ttk.Button(toolbar,text="Run audit",command=self.run,style="Accent.TButton")
        self.start.pack(side="left",padx=(0,6))
        self.stop=ttk.Button(toolbar,text="Cancel",command=self.cancel,state="disabled")
        self.stop.pack(side="left",padx=(0,6))
        self.export=ttk.Button(toolbar,text="Save JSON report",command=self.save,state="disabled")
        self.export.pack(side="left")
        ttk.Label(frame,textvariable=self.summary,style="Kicker.TLabel").pack(anchor="w",pady=(0,6))
        split=ttk.Panedwindow(frame,orient="vertical");split.pack(fill="both",expand=True)
        panel=ttk.Frame(split,style="Card.TFrame");split.add(panel,weight=3)
        self.tree=ttk.Treeview(panel,show="headings",columns=("level","check","path"),height=7)
        for key,label,width in (("level","Level",95),("check","Check",180),("path","Relative path",480)):
            self.tree.heading(key,text=label);self.tree.column(key,width=width,minwidth=60,stretch=key=="path")
        self.tree.tag_configure("risk",foreground="#ff9a91");self.tree.tag_configure("warning",foreground="#ffd18a");self.tree.tag_configure("info",foreground="#a5cbff")
        scroll=ttk.Scrollbar(panel,command=self.tree.yview);self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right",fill="y");self.tree.pack(side="left",fill="both",expand=True)
        self.tree.bind("<<TreeviewSelect>>",self.select)
        details=ttk.Frame(split,style="Card.TFrame",padding=(10,8));split.add(details,weight=2)
        ttk.Label(details,text="Details",style="Card.TLabel").pack(anchor="w")
        self.details=tk.Text(details,wrap="word",state="disabled",font=("Consolas",10),background=PANEL,foreground=TEXT,insertbackground=TEXT,relief="flat",height=6,padx=4,pady=4,highlightthickness=0)
        bar=ttk.Scrollbar(details,command=self.details.yview);self.details.configure(yscrollcommand=bar.set)
        bar.pack(side="right",fill="y");self.details.pack(side="left",fill="both",expand=True)
        ttk.Label(frame,textvariable=self.status,style="Muted.TLabel").pack(anchor="w",pady=(10,0))
        self.detail("Select a folder or ZIP to get started. The scanner never extracts, sends or deletes files.")
        root.protocol("WM_DELETE_WINDOW",self.close)

    def theme(self):
        s=ttk.Style(self.root);s.theme_use("clam")
        s.configure(".",background=BG,foreground=TEXT,font=("Segoe UI",10))
        s.configure("Card.TFrame",background=PANEL);s.configure("Card.TLabel",background=PANEL,foreground=TEXT)
        s.configure("Card.TCheckbutton",background=PANEL,foreground=TEXT,indicatorbackground="#101620")
        s.map("Card.TCheckbutton",background=[("active",PANEL)])
        s.configure("Title.TLabel",font=("Segoe UI",24,"bold"),foreground=TEXT)
        s.configure("Kicker.TLabel",font=("Segoe UI",10,"bold"),foreground="#77adff")
        s.configure("Muted.TLabel",foreground=MUTED)
        s.configure("TButton",background=PANEL,foreground=TEXT,bordercolor=BORDER,padding=(10,7),relief="flat")
        s.map("TButton",background=[("active","#29384b"),("disabled",BG)],foreground=[("disabled",MUTED)])
        s.configure("Accent.TButton",background=ACCENT,foreground="#ffffff",bordercolor=ACCENT)
        s.map("Accent.TButton",background=[("active","#438eed"),("disabled","#38546f")])
        s.configure("TEntry",fieldbackground="#101620",foreground=TEXT,insertcolor=TEXT,bordercolor=BORDER,padding=6)
        s.configure("Treeview",background=PANEL,fieldbackground=PANEL,foreground=TEXT,bordercolor=BORDER,rowheight=29)
        s.configure("Treeview.Heading",background="#263345",foreground=TEXT,font=("Segoe UI",10,"bold"),padding=5)
        s.map("Treeview",background=[("selected","#344d6b")],foreground=[("selected",TEXT)])
        s.configure("TPanedwindow",background=BG)

    def detail(self,text):
        self.details.configure(state="normal");self.details.delete("1.0","end")
        self.details.insert("1.0",text);self.details.configure(state="disabled")
    def folder(self):
        path=filedialog.askdirectory()
        if path:self.target.set(path)
    def archive(self):
        path=filedialog.askopenfilename(filetypes=[("ZIP archive","*.zip")])
        if path:self.target.set(path)
    def run(self):
        try:
            if not self.target.get():raise ValueError("Select a folder or ZIP")
            opt=Options(int(self.cap.get())*MIB,int(self.total.get())*MIB,self.verify.get())
            target=Path(self.target.get())
        except ValueError as exc:
            messagebox.showwarning("SendCheck",str(exc));return
        self.event=threading.Event()
        event=self.event
        self.start.configure(state="disabled");self.stop.configure(state="normal");self.export.configure(state="disabled")
        self.report=None;self.tree.delete(*self.tree.get_children())
        self.summary.set("AUDIT IN PROGRESS")
        self.status.set("Reading selected files…")
        self.detail("Running locally. Existing files are not changed.")
        def worker():
            try:self.results.put((True,audit(target,opt,event)))
            except Cancelled:self.results.put((False,"Audit cancelled"))
            except Exception as exc:self.results.put((False,str(exc)))
        threading.Thread(target=worker,daemon=True).start()
        self.root.after(120,self.poll)
    def poll(self):
        try:ok,value=self.results.get_nowait()
        except queue.Empty:
            self.root.after(120,self.poll);return
        self.event=None;self.start.configure(state="normal");self.stop.configure(state="disabled")
        if not ok:
            self.summary.set("AUDIT NOT COMPLETE");self.status.set(value);self.detail(value);return
        self.report=value
        rows=value["findings"]
        for i,row in enumerate(rows):
            self.tree.insert("","end",iid=str(i),values=(row["severity"].upper(),row["code"],row["path"] or "—"),tags=(row["severity"],))
        counts={k:sum(row["severity"]==k for row in rows) for k in ("risk","warning","info")}
        self.summary.set(f"{'COMPLETE' if value['complete'] else 'PARTIAL'}  |  {value['files']} FILES   {value['bytes']/MIB:.1f} MiB   |   {counts['risk']} RISKS   {counts['warning']} WARNINGS   {value['verified']} VERIFIED")
        self.status.set("Audit finished • Review names and flagged entries before sharing")
        self.detail(render(value));self.export.configure(state="normal")
    def select(self,_=None):
        pick=self.tree.selection()
        if pick and self.report:
            row=self.report["findings"][int(pick[0])]
            self.detail(row["severity"].upper()+" / "+row["code"]+"\n"+(row["path"] or "—")+"\n\n"+row["message"])
    def cancel(self):
        if self.event is not None:self.event.set();self.stop.configure(state="disabled");self.status.set("Cancelling…")
    def close(self):
        if self.event is not None:self.cancel()
        self.root.destroy()
    def save(self):
        if self.report is None:return
        path=filedialog.asksaveasfilename(defaultextension=".report.json",filetypes=[("JSON report","*.json")])
        if path:
            try:save_new(self.report,Path(path));self.status.set("Report saved locally")
            except Exception as exc:messagebox.showerror("SendCheck",str(exc))
def main():
    root=tk.Tk();Window(root);root.mainloop()
if __name__=="__main__":main()
