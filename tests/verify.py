"""Defensive verification on owned, synthetic data and loopback only."""
import argparse
from contextlib import closing,contextmanager
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import select
import sqlite3
import stat
import subprocess
import sys
import tempfile

from jsonschema import Draft202012Validator
from tl_guard.toolkit import Sessions, cookie, password_matches

HERE=Path(__file__).resolve().parents[1]
SCHEMA=json.loads((HERE/"contracts/host-adapter.schema.json").read_bytes())
FIXTURE_TEXT=json.loads((HERE/"fixtures/note.json").read_bytes())["text"]
PASSWORD="SyntheticFixture-Obsidian-42"
CASES={}


def schema(name,data):
    Draft202012Validator({"$defs":SCHEMA["$defs"],"$ref":"#/$defs/"+name},
                         format_checker=Draft202012Validator.FORMAT_CHECKER).validate(data)


def case(name):
    def add(fn):
        CASES["PROD.GUARD."+name]=fn
        return fn
    return add


class App:
    def __init__(self,tmp,runtime):
        self.root=tmp
        self.db=tmp/"security.db"
        self.cmd=[sys.executable,"-m","tl_guard.cli","--runtime",runtime]
        self.port=None

    def file(self,name,raw):
        p=self.root/name
        p.write_bytes(raw)
        p.chmod(0o600)
        return p

    def cli(self,*args,result=0,override=None):
        cmd=self.cmd if override is None else [sys.executable,"-c",override,*self.cmd[3:]]
        p=subprocess.run([*cmd,*map(str,args)],cwd=self.root,capture_output=True,timeout=15)
        assert p.returncode==result,(args,p.returncode,p.stdout,p.stderr)
        return json.loads(p.stdout)

    def vault(self,op,*args,result=0,override=None):
        return self.cli("vault",op,"--root",self.root,*args,result=result,override=override)

    def init(self):
        self.file("fixture-pwd",PASSWORD.encode())
        self.cli("init","--root",self.root,"--password-file","fixture-pwd","--rounds",10)

    def snapshot(self):
        with closing(sqlite3.connect(self.db)) as db:
            row=db.execute("SELECT body FROM note WHERE id=1").fetchone()[0]
            return row,db.execute("SELECT COUNT(*) FROM audit").fetchone()[0]

    @contextmanager
    def serve(self,budget=12,ttl=180):
        p=subprocess.Popen([*self.cmd,"serve","--root",str(self.root),"--budget",str(budget),"--ttl",str(ttl)],
                           cwd=self.root,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            assert select.select([p.stdout],[],[],12)[0],"not ready"
            raw=p.stdout.readline()
            assert raw,(p.poll(),p.stderr.read().decode() if p.poll() is not None else "")
            self.port=json.loads(raw)["port"]
            yield self
        finally:
            p.terminate()
            p.communicate(timeout=8)
            self.port=None

    def req(self,path,body=None,token=None,csrf=None,origin=True,raw=None):
        headers={}
        if token is not None:headers["Cookie"]=token
        if csrf is not None:headers["X-CSRF-Token"]=csrf
        if origin:headers["Origin"]=f"http://127.0.0.1:{self.port}"
        if body is not None or raw is not None:headers["Content-Type"]="application/json"
        with closing(HTTPConnection("127.0.0.1",self.port,timeout=14)) as c:
            c.request("GET" if body is None and raw is None else "POST",path,
                      body=raw if raw is not None else (json.dumps(body) if body is not None else None),headers=headers)
            r=c.getresponse()
            raw_result=r.read()
            data=json.loads(raw_result) if "application/json" in r.getheader("Content-Type","") else raw_result.decode()
            return r.status,data,dict(r.getheaders())

    def login(self,old=None):
        code,data,headers=self.req("/login",{"password":PASSWORD},token=old)
        assert code==200,data
        c=headers["Set-Cookie"]
        assert "HttpOnly" in c and "SameSite=Strict" in c and "Path=/" in c
        assert headers["Cache-Control"]=="no-store"
        return c.split(";")[0],data["csrf"]


@case("BCRYPT")
def bcrypt_case(a):
    a.init()
    assert (a.db.stat().st_mode & 0o777)==0o600 and PASSWORD.encode() not in a.db.read_bytes()
    with closing(sqlite3.connect(a.db)) as db:
        h,=db.execute("SELECT bcrypt_hash FROM credential").fetchone()
    assert h.startswith(b"$2b$10$") and password_matches(PASSWORD,h) and not password_matches("NotTheFixturePassword",h)
    assert not password_matches("é"*37,h)
    with a.serve():
        assert a.req("/login",{"password":"IncorrectFixture-00"})[0]==401
        a.login()


@case("CSRF")
def csrf_case(a):
    a.init()
    with a.serve():
        start=a.snapshot()
        assert a.req("/note",{"text":FIXTURE_TEXT})[0]==401
        t,k=a.login()
        assert a.req("/note",{"text":FIXTURE_TEXT},t,origin=False)[0]==403
        assert a.req("/note",{"text":FIXTURE_TEXT},t,"incorrect-fixture-csrf")[0]==403
        assert a.snapshot()==start
        code,r,_=a.req("/note",{"text":FIXTURE_TEXT},t,k)
        assert code==200 and a.snapshot()==(FIXTURE_TEXT,1)
        with closing(sqlite3.connect(a.db)) as db:
            assert db.execute("SELECT action FROM audit WHERE receipt=?",(r["audit_id"],)).fetchone()==("write_note",)


@case("COOKIE-LIFECYCLE")
def cookies(a):
    a.init()
    with a.serve():
        old,nonce=a.login()
        new,new_nonce=a.login(old)
        assert old!=new and nonce!=new_nonce
        assert a.req("/session",token=old)[0]==401
        status,_,headers=a.req("/logout",{},new,new_nonce)
        assert status==200 and "Max-Age=0" in headers["Set-Cookie"]
        assert a.req("/session",token=new)[0]==401
    now=[1]
    sessions=Sessions(2,capacity=2,clock=lambda:now[0])
    t,k=sessions.issue()
    assert sessions.get(t)==k and "; Secure" in cookie(t,2)
    now[0]=3
    assert sessions.get(t) is None


@case("ENCODING-SQL")
def encoding(a):
    a.init()
    with a.serve():
        t,k=a.login()
        assert a.req("/note",{"text":FIXTURE_TEXT},t,k)[0]==200
        code,html,headers=a.req("/note",token=t)
        assert code==200 and headers["X-Content-Type-Options"]=="nosniff"
        assert "default-src 'none'" in headers["Content-Security-Policy"]
        assert "<b>bold</b>" not in html and "&lt;b&gt;bold&lt;/b&gt;" in html
        item=html.split('id="fixture">',1)[1].split("</script>",1)[0]
        assert "<" not in item and json.loads(item)=={"text":FIXTURE_TEXT}
        assert a.snapshot()==(FIXTURE_TEXT,1)


@case("BOUNDS-REDACTION")
def bounds(a):
    a.init()
    with a.serve():
        t,k=a.login()
        before=a.snapshot()
        assert a.req("/note",{"text":"x"*241},t,k)[0]==400
        assert a.req("/note",{"text":"\u0001"},t,k)[0]==400
        assert a.req("/note",{"text":"x"*4200},t,k)[0]==413
        assert a.req("/note",token=t,csrf=k,raw=b'{"text":"one","text":"two"}')[0]==400
        assert a.snapshot()==before
        assert a.req("/signals")[0]==401
        status,signals,_=a.req("/signals",token=t)
        assert status==200 and signals["signals"]["request_validation_refused"]
        stored=json.dumps(signals)
        assert PASSWORD not in stored and k not in stored and t not in stored and "x"*241 not in stored
        assert all(set(row)=={"code"} for row in signals["events"])


@case("RATE-SIGNALS")
def rate(a):
    a.init()
    with a.serve(budget=4):
        t,_=a.login()
        for _ in range(3):
            assert a.req("/login",{"password":"IncorrectFixture-00"})[0]==401
        code,data,_=a.req("/login",{"password":PASSWORD})
        assert code==429 and data=={"error":"rate_limited"}
        status,signals,_=a.req("/signals",token=t)
        assert status==200 and signals["signals"]["repeated_auth_failures"]
        assert signals["counts"]["rate_limited"]==1


@case("AUDIT-ROLLBACK")
def atomic(a):
    a.init()
    with a.serve():
        t,k=a.login()
        with closing(sqlite3.connect(a.db)) as db,db:
            db.execute("CREATE TRIGGER reject_fixture_audit BEFORE INSERT ON audit "
                       "BEGIN SELECT RAISE(ABORT,'unavailable local audit'); END")
        assert a.req("/note",{"text":"will not be stored"},t,k)[0]==503
        assert a.snapshot()==("",0)


@case("VAULT-ROUNDTRIP")
def vault_roundtrip(a):
    original=b"synthetic confidential file for validation only\n"
    clear=a.file("private",original)
    reg=a.cli("contract")
    schema("register",reg)
    deny=a.vault("keygen","--out","key",result=3)
    schema("receipt",deny)
    assert deny["verdict"]=="DENY" and deny["effect_state"]=="NOT_EXECUTED" and not (a.root/"key").exists()
    for op,args in [
        ("keygen",("--out","key")),
        ("seal",("--key","key","--source","private","--out","encrypted")),
        ("open",("--key","key","--source","encrypted","--out","recovered"))]:
        r=a.vault(op,*args,"--approve")
        schema("receipt",r)
        assert r["effect_state"]=="COMMITTED"
    assert (a.root/"recovered").read_bytes()==clear.read_bytes()
    assert (a.root/"recovered").stat().st_mode & 0o777==0o600
    blob=(a.root/"encrypted").read_bytes()
    assert original not in blob
    a.file("invalid",b"not an authenticated fixture")
    wrong=a.vault("open","--key","key","--source","invalid","--out","rejected","--approve",result=3)
    assert wrong["reason_code"]=="storage_invalid" and not (a.root/"rejected").exists()
    assert a.vault("seal","--key","key","--source","private","--out","recovered","--approve",result=5)["effect_state"]=="FAILED"
    assert (a.root/"recovered").read_bytes()==original


@case("VAULT-CONFINEMENT")
def confined(a):
    a.vault("keygen","--out","key","--approve")
    a.file("regular",b"owned fixture")
    for name,result in (("../outside",3),("symlink",5)):
        if name=="symlink":(a.root/name).symlink_to(a.root/"regular")
        r=a.vault("seal","--key","key","--source",name,"--out","sealed","--approve",result=result)
        assert r["effect_state"]=="FAILED" and not (a.root/"sealed").exists()
    (a.root/"key").chmod(0o644)
    r=a.vault("seal","--key","key","--source","regular","--out","sealed","--approve",result=3)
    assert r["reason_code"]=="confined_path" and not (a.root/"sealed").exists()


@case("GUEST-REFUSAL")
def refusal(a):
    a.file("deny.tarl",b"when true => DENY\n")
    override="from pathlib import Path;from tl_guard import toolkit,cli;toolkit.POLICY=Path('deny.tarl').resolve();raise SystemExit(cli.main())"
    r=a.vault("keygen","--out","key","--approve",result=3,override=override)
    assert r["verdict"]=="DENY" and r["reason_code"]=="rules_unavailable" and not (a.root/"key").exists()


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--runtime",required=True)
    a=p.parse_args()
    print(subprocess.check_output([a.runtime,"--version"],text=True).strip(),flush=True)
    for name,fn in CASES.items():
        with tempfile.TemporaryDirectory(prefix="tl-guard-tests-") as d:
            fn(App(Path(d),a.runtime))
        print("PASS",name,flush=True)
    print(f"{len(CASES)}/{len(CASES)} passed")


if __name__=="__main__":main()
