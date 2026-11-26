"""Encrypt / decrypt APSOVIA backup files with AES-256-GCM.

    BACKUP_ENCRYPTION_KEY=... python scripts/backup_crypt.py encrypt  <in> <out>
    BACKUP_ENCRYPTION_KEY=... python scripts/backup_crypt.py decrypt  <in> <out>
    python scripts/backup_crypt.py newkey

The key is read from the environment (never from the command line, so it does
not show up in the process list). The file is split into 1 MiB chunks; each
chunk is sealed with AES-256-GCM under a nonce made of a random prefix, the
chunk counter and a "last chunk" flag (the STREAM construction). Any change,
reordering or truncation of the file makes decryption fail.

LOSING THE KEY MAKES EVERY ENCRYPTED BACKUP UNREADABLE. Keep a copy in a
password manager, separate from the backups.
"""
import base64
import os
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"APSVBK1\n"
CHUNK = 1024 * 1024


def _key():
    raw = os.environ.get("BACKUP_ENCRYPTION_KEY", "").strip()
    if not raw:
        sys.exit("BACKUP_ENCRYPTION_KEY is not set")
    key = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    if len(key) != 32:
        sys.exit("BACKUP_ENCRYPTION_KEY must be 32 bytes (base64)")
    return AESGCM(key)


def _nonce(prefix, i, last):
    return prefix + struct.pack(">IB", i, 1 if last else 0)


def encrypt(src, dst):
    aes, prefix = _key(), os.urandom(7)
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        fo.write(MAGIC + prefix)
        i, buf = 0, fi.read(CHUNK)
        while True:
            nxt = fi.read(CHUNK)
            last = not nxt
            ct = aes.encrypt(_nonce(prefix, i, last), buf, MAGIC)
            fo.write(struct.pack(">I", len(ct)) + ct)
            if last:
                break
            i, buf = i + 1, nxt


def decrypt(src, dst):
    aes = _key()
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        if fi.read(len(MAGIC)) != MAGIC:
            sys.exit("Not an APSOVIA encrypted backup")
        prefix, i, done = fi.read(7), 0, False
        while True:
            hdr = fi.read(4)
            if not hdr:
                break
            if done:
                sys.exit("Backup is corrupted (data after the last chunk)")
            ct = fi.read(struct.unpack(">I", hdr)[0])
            pt = None
            for last in (False, True):
                try:
                    pt = aes.decrypt(_nonce(prefix, i, last), ct, MAGIC)
                    done = last
                    break
                except Exception:
                    continue
            if pt is None:
                sys.exit("Backup cannot be decrypted: wrong key, or the file was changed")
            fo.write(pt)
            i += 1
        if not done:
            sys.exit("Backup is incomplete (truncated)")


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "newkey":
        print(base64.urlsafe_b64encode(os.urandom(32)).decode())
    elif len(sys.argv) == 4 and sys.argv[1] in ("encrypt", "decrypt"):
        os.umask(0o077)
        {"encrypt": encrypt, "decrypt": decrypt}[sys.argv[1]](sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)
