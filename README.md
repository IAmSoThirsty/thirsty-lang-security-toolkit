# Thirsty-Lang Security Toolkit

A defensive toolkit for owned applications, rebuilt against **Thirsty-Lang
0.9.25**. Native Thirsty-Lang rules decide which HTTP operations and vault
writes can proceed. Python connects those decisions to SQLite, the HTTP
fixture, bcrypt, and the maintained Fernet implementation from Cryptography.

- **Input checks:** bounded UTF-8 JSON, no repeated keys, validated note types
  and lengths, and rejection before protected writes.
- **Output encoding and database access:** context-specific HTML text escaping,
  safe JSON in an inert script-data element, and bound SQLite parameters.
- **Sessions and CSRF:** expiring random sessions, rotation and logout, exact
  origin checks, and independent per-session anti-forgery tokens.
- **Passwords and rate limits:** library bcrypt with no silent truncation;
  login attempts are bounded per process before password verification.
- **Defensive signals:** bounded, redacted records classify refused inputs and
  repeated credential failures in the hosted fixture. They do not scan targets.
  The legacy general-purpose pattern detector is still open in the feature ledger.
- **Encrypted storage:** a local, explicit-output vault round-trips files using
  authenticated encryption, refuses invalid ciphertext, and cannot overwrite the
  destination. Native rules admit the requested operation; the cryptographic
  operations are implemented by the established library.

## Run the fixture on Linux

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test]'
lab="$(mktemp -d)"
(umask 077; printf '%s' 'SyntheticFixture-Obsidian-42' > "$lab/demo-password")
tl-guard init --root "$lab" --password-file demo-password
tl-guard serve --root "$lab" --port 18700
```

From another terminal use the same private lab path. The login response
includes a CSRF token; pass it as the X-CSRF-Token header on a write.

```sh
curl -fsS -c "$lab/demo-cookies" http://127.0.0.1:18700/login \
  -H 'Origin: http://127.0.0.1:18700' -H 'Content-Type: application/json' \
  -d '{"password":"SyntheticFixture-Obsidian-42"}'
curl -fsS -b "$lab/demo-cookies" http://127.0.0.1:18700/note \
  -H 'Origin: http://127.0.0.1:18700' -H 'Content-Type: application/json' \
  -H 'X-CSRF-Token: COPY_TOKEN_FROM_LOGIN' --data-binary @fixtures/note.json
curl -fsS -b "$lab/demo-cookies" http://127.0.0.1:18700/signals
```

## Run a local vault round trip

```sh
(umask 077; printf '%s' 'Synthetic file for this fixture' > "$lab/plain")
tl-guard vault keygen --root "$lab" --out fixture.key --approve
tl-guard vault seal --root "$lab" --key fixture.key --source plain --out sealed --approve
tl-guard vault open --root "$lab" --key fixture.key --source sealed --out recovered --approve
cmp "$lab/plain" "$lab/recovered"
```

The vault creates copies only. Guard the key separately; losing it prevents
recovery. Do not put real credentials in these examples. The HTTP fixture
binds only to loopback and deliberately does not use TLS; its reusable cookie
helper defaults to Secure, while this fixture disables that flag. Sessions,
rate limits, and redacted signals are process-local. This is not a hosted
authentication service, generic JavaScript sanitizer, intrusion toolkit, or
production key-management system.

```sh
python tests/verify.py --runtime "$(command -v thirsty)"
```

[Security contract](contracts/security.md) · [Feature ledger](feature-ledger.json) ·
[Evidence](evidence/)

MIT. See [LICENSE](LICENSE).
