#!/usr/bin/env python3
"""Offline verifier for Portunus audit export bundles (portunus-audit-export/1).

    python3 verify-offline.py [BUNDLE_DIR] [--key-id KEY_ID]

Needs only the Python 3 standard library: no Portunus, no `cryptography`, no
openssl. `portunus audit export` copies this file into every bundle.

Checks, in order:
  1. the manifest names plain files inside the bundle;
  2. audit.pub is the key the manifest names, and (with --key-id) the key
     you expect -- get that id out of band from the log's owner
     (`portunus audit keygen` prints it); without a pinned id, a bundle
     re-signed with someone else's key is only self-consistent;
  3. the Ed25519 signature in audit.sig covers the manifest bytes exactly;
  4. the SHA-256 of the entries file matches the manifest's content_hash;
  5. the hash chain is intact line by line, and entry_count / chain_hash
     match the manifest.

The HMAC `sig` on each entry is not checked here: that key is secret and
stays with the log's owner. The Ed25519 signature covers those fields too.

Exit 0 and PASS when every check holds; exit 1 and FAIL with the reason
otherwise; exit 2 on a usage error.
"""
import base64
import hashlib
import json
import os
import sys

FORMAT = "portunus-audit-export/1"
# Must match portunus.audit (tests pin them together).
CHAIN_FIELDS = ("seq", "actor", "task", "action", "secret", "result", "prev")
HASHED_ORDER = ("seq", "ts", "actor", "task", "action", "secret", "result", "prev")
# DER prefix of an Ed25519 SubjectPublicKeyInfo; the raw 32-byte key follows.
_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


class Fail(Exception):
    pass


# --- Ed25519 verification (RFC 8032, section 6 reference code) --------------
# Verification only: it handles public data, so constant time is not needed.

_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _inv(x):
    return pow(x, _P - 2, _P)


def _add(a, b):
    A = (a[1] - a[0]) * (b[1] - b[0]) % _P
    B = (a[1] + a[0]) * (b[1] + b[0]) % _P
    C = 2 * a[3] * b[3] * _D % _P
    D = 2 * a[2] * b[2] % _P
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _P, G * H % _P, F * G % _P, E * H % _P)


def _mul(s, pt):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        s >>= 1
    return q


def _equal(a, b):
    return ((a[0] * b[2] - b[0] * a[2]) % _P == 0
            and (a[1] * b[2] - b[1] * a[2]) % _P == 0)


def _recover_x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _decompress(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


_GY = 4 * _inv(5) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def ed25519_verify(public, msg, signature):
    """True iff `signature` is a valid Ed25519 signature of `msg` by `public`."""
    if len(public) != 32 or len(signature) != 64:
        return False
    a = _decompress(public)
    r = _decompress(signature[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + msg).digest(), "little") % _L
    return _equal(_mul(s, _G), _add(r, _mul(h, a)))


# --- bundle checks -----------------------------------------------------------

def _plain_name(manifest, field):
    name = manifest.get(field)
    if (not isinstance(name, str) or not name or name in (".", "..")
            or "/" in name or "\\" in name or os.path.isabs(name)):
        raise Fail(f"manifest field {field!r} is not a plain file name")
    return name


def _raw_public_key(pem):
    lines = [ln.strip() for ln in pem.decode("ascii", "replace").splitlines()]
    try:
        start = lines.index("-----BEGIN PUBLIC KEY-----")
        end = lines.index("-----END PUBLIC KEY-----")
        der = base64.b64decode("".join(lines[start + 1:end]), validate=True)
    except (ValueError, base64.binascii.Error):
        raise Fail("public key is not a PEM Ed25519 public key")
    if len(der) != 44 or not der.startswith(_SPKI_PREFIX):
        raise Fail("public key is not an Ed25519 public key")
    return der[len(_SPKI_PREFIX):]


def _body(entry):
    return json.dumps({k: entry[k] for k in HASHED_ORDER if k in entry},
                      separators=(",", ":"), sort_keys=False)


def walk_chain(data):
    """(entry count, last hash) of an intact chain; raises Fail at the first
    bad line. Mirrors portunus.audit.check_lines (hash chain only)."""
    prev, count = "genesis", 0
    for n, line in enumerate(data.decode("utf-8", "replace").split("\n"), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except ValueError as exc:
            raise Fail(f"hash chain broken at line {n}: unparseable JSON: {exc}")
        if not isinstance(entry, dict):
            raise Fail(f"hash chain broken at line {n}: entry is not a JSON object")
        # A resealed log starts with a `reseal` entry anchored to the
        # archived log's tail hash instead of "genesis".
        if (count == 0 and entry.get("action") == "reseal"
                and isinstance(entry.get("prev"), str) and entry["prev"]):
            prev = entry["prev"]
        if not all(k in entry for k in CHAIN_FIELDS) or not isinstance(entry["prev"], str):
            raise Fail(f"hash chain broken at line {n}: entry is missing chain fields")
        if entry["prev"] != prev:
            raise Fail(f"hash chain broken at line {n}: prev hash does not match "
                       "the preceding entry")
        calc = hashlib.sha256((entry["prev"] + _body(entry)).encode()).hexdigest()
        if calc != entry.get("h"):
            raise Fail(f"hash chain broken at line {n}: hash mismatch (entry was modified)")
        prev = entry["h"]
        count += 1
    return count, prev


def verify_bundle(bundle, pinned_key_id=None):
    """Run every check; returns a list of OK lines or raises Fail."""
    manifest_path = os.path.join(bundle, "audit-manifest.json")
    try:
        with open(manifest_path, "rb") as fh:
            manifest_bytes = fh.read()
        manifest = json.loads(manifest_bytes)
    except (OSError, ValueError) as exc:
        raise Fail(f"cannot read manifest: {exc}")
    if not isinstance(manifest, dict) or manifest.get("format") != FORMAT:
        raise Fail(f"not a {FORMAT} manifest")
    entries_file = _plain_name(manifest, "entries_file")
    sig_file = _plain_name(manifest, "signature_file")
    pub_file = _plain_name(manifest, "public_key_file")
    if manifest.get("signature_alg") != "ed25519" or manifest.get("content_hash_alg") != "sha256":
        raise Fail("unsupported signature or hash algorithm")

    def read(name):
        try:
            with open(os.path.join(bundle, name), "rb") as fh:
                return fh.read()
        except OSError as exc:
            raise Fail(f"cannot read {name}: {exc}")

    ok = []
    public = _raw_public_key(read(pub_file))
    key_id = hashlib.sha256(public).hexdigest()[:16]
    if manifest.get("sign_key_id") != key_id:
        raise Fail(f"manifest key id does not match {pub_file} ({key_id})")
    if pinned_key_id is not None and pinned_key_id != key_id:
        raise Fail(f"public key id {key_id} does not match the pinned key id {pinned_key_id}")
    ok.append(f"key id:       {key_id}" + (" (pinned)" if pinned_key_id else
                                           " (not pinned; compare it with the owner's)"))

    try:
        signature = base64.b64decode(read(sig_file).strip(), validate=True)
    except (ValueError, base64.binascii.Error):
        raise Fail("signature file is not base64")
    if not ed25519_verify(public, manifest_bytes, signature):
        raise Fail("Ed25519 signature does not match the manifest")
    ok.append("signature:    OK (Ed25519 over the manifest)")

    data = read(entries_file)
    actual = hashlib.sha256(data).hexdigest()
    if actual != manifest.get("content_hash"):
        raise Fail(f"content hash mismatch: manifest {manifest.get('content_hash')}, "
                   f"{entries_file} {actual}")
    ok.append(f"content hash: OK ({actual[:16]}...)")

    count, chain_hash = walk_chain(data)
    if count != manifest.get("entry_count"):
        raise Fail(f"entry_count mismatch: manifest {manifest.get('entry_count')}, log {count}")
    if chain_hash != manifest.get("chain_hash"):
        raise Fail("chain_hash does not match the last entry")
    ok.append(f"hash chain:   INTACT ({count} entries)")
    return ok


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    pinned = None
    if "--key-id" in args:
        i = args.index("--key-id")
        if i + 1 >= len(args):
            print("usage: verify-offline.py [BUNDLE_DIR] [--key-id KEY_ID]", file=sys.stderr)
            return 2
        pinned = args[i + 1]
        del args[i:i + 2]
    if len(args) > 1 or any(a.startswith("-") for a in args):
        print("usage: verify-offline.py [BUNDLE_DIR] [--key-id KEY_ID]", file=sys.stderr)
        return 2
    bundle = args[0] if args else os.path.dirname(os.path.abspath(__file__))
    try:
        lines = verify_bundle(bundle, pinned)
    except Fail as exc:
        print(f"FAIL: {exc}")
        return 1
    for line in lines:
        print(f"  {line}")
    print("PASS: bundle verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
