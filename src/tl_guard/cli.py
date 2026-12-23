"""CLI for the local defensive reference application and vault."""
import argparse
from contextlib import closing
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import sys
from threading import BoundedSemaphore

from .toolkit import (Audit, Gate, LoginBudget, MAX_BODY, Refused, Scope, Sessions, cookie,
                      equals, json_input, password_hash, password_matches, password_valid,
                      safe_html, script_json, vault, wire)

DB="security.db"
SCHEMA="""
CREATE TABLE credential(id INTEGER PRIMARY KEY CHECK(id=1), bcrypt_hash BLOB NOT NULL);
CREATE TABLE note(id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL);
CREATE TABLE audit(receipt TEXT PRIMARY KEY, action TEXT NOT NULL);
INSERT INTO note VALUES(1,'');
"""
CODE={"approval_required":403,"origin_required":403,"rate_limited":429,"invalid_input":400,
      "session_required":401,"csrf_required":403,"input_limit":413,"rules_unavailable":503}


def approved_root(root):
    # The operator owns this directory; another actor with the same OS identity
    # is outside the fixture's trust model.
    with Scope(root):
        return root.resolve()


def connect(root,name=DB,mode="rw"):
    dbfile=root/name
    props=dbfile.lstat()
    if not stat.S_ISREG(props.st_mode) or props.st_uid!=os.geteuid() or props.st_nlink!=1 or stat.S_IMODE(props.st_mode)&0o077:
        raise Refused("confined_path")
    db=sqlite3.connect(dbfile.as_uri()+"?mode="+mode,uri=True,timeout=3)
    db.execute("PRAGMA trusted_schema=OFF")
    return db


def init(root,password_file,rounds):
    root=approved_root(root)
    with Scope(root) as fs:
        try:plain=fs.read(password_file,80,secret=True).decode("utf-8")
        except UnicodeError:raise Refused("invalid_input") from None
        digest=password_hash(plain,rounds)
        fs.write_new(DB,b"")
    with closing(connect(root)) as db,db:
        db.executescript("BEGIN IMMEDIATE;"+SCHEMA)
        db.execute("INSERT INTO credential VALUES(1,?)",(digest,))
    return {"initialized":True}


class Server(ThreadingHTTPServer):
    request_queue_size=16
    def __init__(self,*args):
        self.slots=BoundedSemaphore(8)
        super().__init__(*args)
    def get_request(self):
        obj,addr=super().get_request()
        obj.settimeout(2)
        return obj,addr
    def process_request(self,req,addr):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(req)
            return
        try: super().process_request(req,addr)
        except Exception:
            self.slots.release()
            raise
    def process_request_thread(self,req,addr):
        try:super().process_request_thread(req,addr)
        finally:self.slots.release()
    def handle_error(self,request,client_address):
        self.audit.report("host_failure")


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*_):pass
    def send_error(self,code,message=None,explain=None):
        # Do not echo malformed request text or library exception details.
        self.reply(code,{"error":"invalid_payload"})
    def reply(self,status,payload,c=None,html=False):
        raw=payload.encode("utf-8") if html else wire(payload)
        self.send_response(status)
        self.send_header("Content-Type","text/html; charset=utf-8" if html else "application/json")
        self.send_header("Content-Length",str(len(raw)))
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Security-Policy","default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Referrer-Policy","no-referrer")
        if c is not None:self.send_header("Set-Cookie",c)
        self.end_headers()
        self.wfile.write(raw)
    def refuse(self,reason,status=None):
        self.server.audit.report(reason)
        self.reply(status if status is not None else CODE.get(reason,400),{"error":reason})
    def host(self):
        expected=f"127.0.0.1:{self.server.server_port}"
        return self.headers.get_all("Host",[])==[expected]
    def origin(self):
        return self.headers.get_all("Origin",[])==[f"http://127.0.0.1:{self.server.server_port}"]
    def session_id(self):
        h=self.headers.get_all("Cookie",[])
        if len(h)!=1 or len(h[0])>1024:return None
        try:
            c=SimpleCookie()
            c.load(h[0])
            obj=c.get("guard")
            if obj and re.fullmatch(r"[A-Za-z0-9_-]{43}",obj.value):return obj.value
        except CookieError:pass
        return None
    def body(self):
        ls=self.headers.get_all("Content-Length",[])
        if (self.headers.get("Transfer-Encoding") or len(ls)!=1 or not re.fullmatch(r"[0-9]{1,6}",ls[0])
                or self.headers.get_all("Content-Type",[])!=["application/json"]):
            raise Refused("invalid_payload")
        n=int(ls[0])
        if n>MAX_BODY:raise Refused("input_limit")
        try:
            raw=self.rfile.read(n)
            if len(raw)!=n:raise ValueError
            return json_input(raw)
        except (ValueError,UnicodeError,TimeoutError,RecursionError):
            raise Refused("invalid_payload") from None
    def do_GET(self):
        if not self.host():self.refuse("origin_required");return
        if self.path=="/health":self.reply(200,{"ready":True});return
        if self.path not in ("/note","/session","/signals"):self.reply(404,{"error":"not_found"});return
        with self.server.sessions.lock:
            token=self.session_id()
            nonce=self.server.sessions.get(token)
            action,reason=self.server.gate.decide("read",session_ok=nonce is not None)
            if action!="read_note":self.refuse(reason);return
            if self.server.sessions.get(token) is None:self.refuse("session_required");return
            if self.path=="/session":
                self.reply(200,{"csrf":nonce})
                return
            if self.path=="/signals":
                logs=self.server.audit.summary()
                counts=logs["counts"]
                logs["signals"]={
                    "repeated_auth_failures":counts.get("bad_credentials",0)+counts.get("rate_limited",0)>=3,
                    "request_validation_refused":any(counts.get(k,0) for k in ("csrf_required","invalid_input","invalid_payload","input_limit")),
                }
                self.reply(200,logs)
                return
            with closing(connect(self.server.root,mode="ro")) as db:
                value,=db.execute("SELECT body FROM note WHERE id=?",(1,)).fetchone()
        self.reply(200,"<!doctype html><title>Owned note</title><p>"+safe_html(value)+
                   "</p><script type=\"application/json\" id=\"fixture\">"+
                   script_json({"text":value})+"</script>",html=True)
    def do_POST(self):
        if not self.host():self.refuse("origin_required");return
        if self.path not in ("/login","/logout","/note"):self.reply(404,{"error":"not_found"});return
        token=self.session_id()
        try:
            value=self.body()
            if self.path=="/login":
                pwd=value.get("password") if isinstance(value,dict) and set(value)=={"password"} else None
                with self.server.budget.observe() as attempts:
                    action,reason=self.server.gate.decide("login",origin_ok=self.origin(),
                        attempts=attempts,budget=self.server.budget.budget,valid_password_shape=password_valid(pwd))
                    if action!="verify_password":
                        # Malformed origin-valid attempts also consume bounded opportunity.
                        if reason=="invalid_input":self.server.budget.used()
                        self.refuse(reason);return
                    self.server.budget.used()
                with closing(connect(self.server.root,mode="ro")) as db:
                    hashed,=db.execute("SELECT bcrypt_hash FROM credential WHERE id=?",(1,)).fetchone()
                if not password_matches(pwd,hashed):self.refuse("bad_credentials",401);return
                issued,csrf=self.server.sessions.issue(token)
                self.server.audit.report("login_ok")
                self.reply(200,{"csrf":csrf},cookie(issued,self.server.sessions.ttl,secure=False))
                return
            with self.server.sessions.lock:
                csrf=self.server.sessions.get(token)
                nonce=self.headers.get_all("X-CSRF-Token",[])
                note=value.get("text") if isinstance(value,dict) else None
                printable=isinstance(note,str) and note.strip()!="" and all(c.isprintable() for c in note)
                action,reason=self.server.gate.decide("logout" if self.path=="/logout" else "note",
                    origin_ok=self.origin(),session_ok=csrf is not None,csrf_ok=len(nonce)==1 and equals(nonce[0],csrf),
                    body=value,printable=printable)
                if action=="deny":self.refuse(reason);return
                if self.server.sessions.get(token) is None:self.refuse("session_required");return
                if action=="logout":
                    self.server.sessions.revoke(token)
                    self.server.audit.report("logout_ok")
                    self.reply(200,{"logout":True},cookie(token,0,secure=False))
                    return
                if action!="write_note":self.refuse("rules_unavailable");return
                with closing(connect(self.server.root)) as db,db:
                    db.execute("BEGIN IMMEDIATE")
                    # Recheck expiry at the effect, after acquiring the write lock.
                    if self.server.sessions.get(token) is None:raise Refused("session_required")
                    db.execute("UPDATE note SET body=? WHERE id=?",(note,1))
                    rid=secrets.token_hex(16)
                    db.execute("INSERT INTO audit VALUES(?,?)",(rid,"write_note"))
                self.server.audit.report("saved")
            self.reply(200,{"saved":True,"audit_id":rid})
        except Refused as e:self.refuse(str(e))
        except (OSError, sqlite3.Error):self.refuse("host_failure",503)


def serve(args,gate):
    if not 0<=args.port<=65535 or not 1<=args.budget<=30 or not 1<=args.ttl<=3600:
        raise Refused("invalid_input")
    root=approved_root(args.root)
    with closing(connect(root,mode="ro")) as db:db.execute("SELECT id FROM note WHERE id=1").fetchone()
    with Server(("127.0.0.1",args.port),Handler) as s:
        s.root,s.gate=root,gate
        s.sessions,s.budget,s.audit=Sessions(args.ttl),LoginBudget(args.budget),Audit()
        print(wire({"port":s.server_port,"host":"127.0.0.1"}).decode(),flush=True)
        s.serve_forever()


def parse():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runtime",default="thirsty")
    sub=p.add_subparsers(dest="cmd",required=True)
    sub.add_parser("contract")
    a=sub.add_parser("init")
    a.add_argument("--root",required=True,type=Path)
    a.add_argument("--password-file",required=True)
    a.add_argument("--rounds",type=int,default=12)
    a=sub.add_parser("serve")
    a.add_argument("--root",required=True,type=Path)
    a.add_argument("--port",type=int,default=0)
    a.add_argument("--budget",type=int,default=10)
    a.add_argument("--ttl",type=int,default=900)
    a=sub.add_parser("vault")
    a.add_argument("op",choices=("keygen","seal","open"))
    a.add_argument("--root",required=True,type=Path)
    a.add_argument("--key")
    a.add_argument("--source")
    a.add_argument("--out",required=True)
    a.add_argument("--approve",action="store_true")
    return p


def main():
    n=parse().parse_args()
    result=0
    try:
        if n.cmd=="init":reply=init(n.root,n.password_file,n.rounds)
        else:
            gate=Gate(n.runtime)
            if n.cmd=="contract":reply=gate.registration()
            elif n.cmd=="serve":
                serve(n,gate)
                return 0
            else:
                if n.op!="keygen" and not (n.key and n.source):raise Refused("invalid_input")
                result,reply=vault(gate,n.op,n.root,n.approve,n.key,n.source,n.out)
    except Refused as e:result,reply=3,{"error":str(e)}
    except (OSError,sqlite3.Error):result,reply=5,{"error":"host_failure"}
    except KeyboardInterrupt:return 130
    print(wire(reply).decode())
    return result


if __name__=="__main__":
    raise SystemExit(main())
