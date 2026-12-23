"""Reusable defensive primitives and the Thirsty-Lang decision boundary."""
from collections import Counter, deque
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from html import escape
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
from threading import RLock
import time

import bcrypt
from cryptography.fernet import Fernet, InvalidToken

ROOT=Path(__file__).resolve().parent
POLICY=ROOT/"rules.tarl"
PROGRAM=ROOT/"rules.thirsty"
FILE_CAP=65536
TOKEN_CAP=100000
MAX_BODY=4096
NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}\Z")
DENIALS={"approval_required","unsupported_operation","origin_required","rate_limited",
        "invalid_input","session_required","csrf_required"}
ACTIONS={"vault":{"keygen","seal","open"},"login":{"verify_password"},
         "read":{"read_note"},"note":{"write_note"},"logout":{"logout"}}
EVENTS=DENIALS | {"rules_unavailable","bad_credentials","host_failure","saved","login_ok","logout_ok",
                  "vault_ok","invalid_payload","input_limit","confined_path","storage_invalid"}


class Refused(Exception): pass


def wire(obj):return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()


def json_input(raw):
    def pairs(items):
        d={}
        for k,v in items:
            if k in d: raise ValueError("duplicate")
            d[k]=v
        return d
    def invalid(_): raise ValueError("nonfinite")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)


def hash_value(blob):return sha256(blob).hexdigest()


class Gate:
    def __init__(self,runtime):
        exe=shutil.which(runtime)
        if not exe: raise Refused("rules_unavailable")
        self.exe=str(Path(exe).resolve())
        try: version=subprocess.run([self.exe,"--version"],capture_output=True,timeout=6)
        except (OSError,subprocess.TimeoutExpired):raise Refused("rules_unavailable") from None
        if version.returncode or version.stdout.strip()!=b"Thirsty-Lang 0.9.25":
            raise Refused("rules_unavailable")
        self.policy_hash=hash_value(POLICY.read_bytes())
        self.adapter_hash=hash_value(Path(__file__).read_bytes()+(ROOT/"cli.py").read_bytes())

    def decide(self,kind,**facts):
        try:
            data=wire({"kind":kind,**facts})
            if len(data)>=16384:return "deny","input_limit"
            result=subprocess.run([self.exe,"run","--policy",str(POLICY),"--max-stdin-bytes","16384",
                "--max-stdout-bytes","1024","--max-steps","12000",str(PROGRAM)],
                input=data+b"\n",capture_output=True,timeout=5)
            if result.returncode or result.stderr:return "deny","rules_unavailable"
            v=json_input(result.stdout)
            if isinstance(v,dict) and set(v)=={"action","reason"}:
                a,r=v["action"],v["reason"]
                if isinstance(a,str) and isinstance(r,str):
                    if (a=="deny" and r in DENIALS) or (a in ACTIONS.get(kind,()) and r=="approved"):
                        return a,r
        except (OSError, ValueError, subprocess.TimeoutExpired, RecursionError):
            pass
        return "deny","rules_unavailable"

    def registration(self):
        return {"schema":"HAP-1","adapter_id":"tl-guard","adapter_version":"0.1.0",
                "host_profile":"linux-local-owned-fixtures","owner":"Thirsty's Projects LLC",
                "adapter_sha256":self.adapter_hash,"declared_capabilities":[
                    {"capability_id":"vault."+op,"action":"write","resource_selector":"local-vault",
                     "input_schema_ref":"contracts/security.md#vault","output_schema_ref":"contracts/security.md#receipts",
                     "max_bytes":TOKEN_CAP,"timeout_ms":5000,"effect_class":"write"} for op in ("keygen","seal","open")
                ]}

    def receipt(self,op,intent,decision,reason,state):
        return {"schema":"HAP-1","request_id":secrets.token_hex(16),"adapter_id":"tl-guard",
                "capability_id":"vault."+op,"action":"write","canonical_resource":"local-vault",
                "authority_ref":"explicit-local-operator" if intent["approved"] else "none",
                "adapter_sha256":self.adapter_hash,"input_sha256":hash_value(wire(intent)),
                "policy_sha256":self.policy_hash,"decided_at_utc":datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "verdict":decision,"reason_code":reason,"effect_state":state,"audit_ref":None}


def password_valid(value):
    if not isinstance(value,str):return False
    try:
        raw=value.encode("utf-8")
    except UnicodeError:
        return False
    return 12<=len(raw)<=72 and not any(ord(c)<32 or ord(c)==127 for c in value)


def password_hash(value,rounds=12):
    if not password_valid(value) or not 10<=rounds<=15:raise Refused("invalid_input")
    return bcrypt.hashpw(value.encode("utf-8"),bcrypt.gensalt(rounds=rounds))


def password_matches(value,hashed):
    if not password_valid(value):return False
    try:return bcrypt.checkpw(value.encode("utf-8"),hashed)
    except ValueError:return False


def safe_html(value):return escape(value,quote=True)


def script_json(value):
    # JSON in a script data element, not a sanitizer for executable JavaScript.
    return wire(value).decode().replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")


def equals(a,b):
    return isinstance(a,str) and isinstance(b,str) and hmac_compare(a,b)


def hmac_compare(a,b):
    import hmac
    return hmac.compare_digest(a.encode("utf-8",errors="surrogatepass"),b.encode("utf-8",errors="surrogatepass"))


def cookie(token,ttl,secure=True):
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}",token) or ttl<0:raise Refused("invalid_input")
    return f"guard={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={ttl}"+("; Secure" if secure else "")


class Sessions:
    def __init__(self,ttl,capacity=128,clock=time.monotonic):
        self.ttl,self.capacity,self.clock=ttl,capacity,clock
        self.lock=RLock()
        self.rows={}
    def prune(self,now):
        for token in tuple(self.rows):
            if self.rows[token][1]<=now:del self.rows[token]
    def issue(self,old=None):
        with self.lock:
            now=self.clock()
            self.prune(now)
            self.rows.pop(old,None)
            if len(self.rows)>=self.capacity:self.rows.pop(next(iter(self.rows)))
            token,csrf=secrets.token_urlsafe(32),secrets.token_urlsafe(32)
            self.rows[token]=(csrf,now+self.ttl)
            return token,csrf
    def get(self,token):
        with self.lock:
            self.prune(self.clock())
            item=self.rows.get(token)
            return item[0] if item else None
    def revoke(self,token):
        with self.lock:self.rows.pop(token,None)


class Audit:
    def __init__(self,capacity=128):
        self.ring=deque(maxlen=capacity)
        self.count=Counter()
        self.lock=RLock()
    def report(self,code):
        if code not in EVENTS:return
        with self.lock:
            self.ring.append({"code":code})
            self.count[code]+=1
    def summary(self):
        with self.lock:return {"counts":dict(self.count),"events":list(self.ring)}


class LoginBudget:
    """Bounded, process-local counter for the single loopback peer."""
    def __init__(self,budget,window=60,clock=time.monotonic):
        self.budget,self.window,self.clock=budget,window,clock
        self.events=deque(maxlen=budget)
        self.lock=RLock()
    @contextmanager
    def observe(self):
        with self.lock:
            now=self.clock()
            while self.events and self.events[0]<=now-self.window:self.events.popleft()
            yield len(self.events)
    def used(self): self.events.append(self.clock())


class Scope:
    """Owned POSIX directory with regular, non-symlink, single-component files."""
    def __init__(self,root):
        if not all(hasattr(os,s) for s in ("O_NOFOLLOW","O_DIRECTORY","geteuid")):
            raise Refused("confined_path")
        self.fd=os.open(root,os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECTORY)
        mode=os.fstat(self.fd)
        if mode.st_uid!=os.geteuid() or stat.S_IMODE(mode.st_mode)&0o077:
            os.close(self.fd)
            raise Refused("confined_path")
    def __enter__(self):return self
    def __exit__(self,*exc):os.close(self.fd)
    @staticmethod
    def name(value):
        if not isinstance(value,str) or NAME.fullmatch(value) is None or value in (".",".."):
            raise Refused("confined_path")
        return value
    def read(self,name,limit,secret=False):
        fd=os.open(self.name(name),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=self.fd)
        with os.fdopen(fd,"rb") as f:
            meta=os.fstat(f.fileno())
            if not stat.S_ISREG(meta.st_mode) or meta.st_nlink!=1 or meta.st_uid!=os.geteuid():
                raise Refused("confined_path")
            if secret and stat.S_IMODE(meta.st_mode)&0o077:raise Refused("confined_path")
            data=f.read(limit+1)
            if len(data)>limit:raise Refused("input_limit")
            return data
    def write_new(self,name,data):
        name=self.name(name)
        tmp=".guard-"+secrets.token_hex(16)
        fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=self.fd)
        try:
            with os.fdopen(fd,"wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            # No overwrite. The destination name appears only after all bytes are written.
            os.link(tmp,name,src_dir_fd=self.fd,dst_dir_fd=self.fd,follow_symlinks=False)
        finally:
            os.unlink(tmp,dir_fd=self.fd)


def vault(gate,op,root,approved,key,source,out):
    intent={"approved":approved,"action":op,"source":source,"key":key,"destination":out}
    action,reason=gate.decide("vault",op=op,approved=approved)
    if action!=op:
        return 3,gate.receipt(op,intent,"DENY",reason,"NOT_EXECUTED")
    try:
        with Scope(root) as fs:
            if op=="keygen":
                fs.write_new(out,Fernet.generate_key())
            else:
                locked=Fernet(fs.read(key,64,secret=True))
                if op=="seal":
                    payload=locked.encrypt(fs.read(source,FILE_CAP,secret=True))
                else:
                    payload=locked.decrypt(fs.read(source,TOKEN_CAP))
                    if len(payload)>FILE_CAP:raise Refused("input_limit")
                fs.write_new(out,payload)
    except InvalidToken:
        return 3,gate.receipt(op,intent,"ALLOW","storage_invalid","FAILED")
    except Refused as e:
        return 3,gate.receipt(op,intent,"ALLOW",str(e),"FAILED")
    except (OSError, ValueError):
        return 5,gate.receipt(op,intent,"ALLOW","host_failure","FAILED")
    return 0,gate.receipt(op,intent,"ALLOW","vault_ok","COMMITTED")
