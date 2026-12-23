# Security boundary

Fixture operator and their OS identity are trusted. The server is loopback
only, rejects unexpected Host headers, and requires an exact local Origin
for mutations. The HTTP fixture is not TLS-enabled and is not safe to expose
to other devices. Do not run it with production credentials. The helper's
default cookie flags (Secure, HttpOnly, SameSite=Strict) are testable
independently; the local non-TLS fixture turns Secure off.

JSON request bodies are capped at 4 KiB. Transfer encodings, repeated object
keys, non-finite values and unsupported content types are refused. The guest
decides if a known operation is permitted; it only sees password-shape facts,
never the password, hash or session/CSRF token. Length applies before bcrypt
verification (12–72 UTF-8 bytes). Rate limits use the actual loopback connection
and not caller-supplied headers. Fresh successful login rotates the session;
expiry is checked again after acquiring the SQLite write lock. The note update
uses bound SQL parameters and shares a transaction with its durable audit row.
A refusal or audit insertion failure produces no note update. Session tokens
and CSRF tokens are separate; both are required for a note mutation or logout.

HTML encoding applies to text in the fixture template. Script-data encoding
produces JSON without literal angle brackets or ampersands; it is not arbitrary
JavaScript or HTML sanitization. The service sends a deny-by-default CSP. Redacted
signals contain only fixed event codes and counts. They help review this fixture's
requests; they neither scan an external service nor assert that every refused
input was an attack.

## Vault

The explicit approval flag is a local operator signal, not delegated identity.
The caller supplies a private owned Linux directory and single-component
input/output names. The adapter refuses symlinks, hard-linked inputs, irregular
objects, and insecure key or plaintext permissions. Inputs are bounded to
64 KiB of plaintext, 100,000 bytes of ciphertext, and 64 key bytes. Operation
admission is checked before opening files. The encrypted output uses the
library's standard Fernet representation; authentication failure never creates
an output. The output is written completely before exclusive local publication;
an existing destination is never overwritten. The host does not delete the
original file, transmit data, or manage customer keys. Fernet is not a substitute
for managed key storage or secret rotation.

## Receipts

The contract command emits HAP-1 registration for each vault write.
Receipts contain only hashes of adapter, policy, and the normalized operation
intent (names and action, never key or payload bytes). DENY/NOT_EXECUTED means
the intended file directories were not opened. ALLOW/FAILED means the guest
allowed the operation but host checks or I/O prevented safe completion.
ALLOW/COMMITTED reports a successfully published output. Vault receipts are
printed synchronously, not persisted. The HTTP note audit is a separate
durable SQLite row, not a telemetry or vault receipt.
