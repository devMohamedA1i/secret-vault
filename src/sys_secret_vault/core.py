"""Local password-derived (scrypt + HMAC) encrypted KV secret store."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import sqlite3

_SALT_LEN = 16
_NONCE_LEN = 16
_KEY_LEN = 32


def derive_key(password, salt, iterations=100000):
    return hashlib.scrypt(
        str(password).encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=_KEY_LEN
    )


def _keystream(key, nonce, length):
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest())
        counter += 1
    return bytes(out[:length])


def encrypt_value(plaintext, key, nonce=None):
    nonce = nonce or os.urandom(_NONCE_LEN)
    data = str(plaintext).encode("utf-8")
    stream = _keystream(key, nonce, len(data))
    ciphertext = bytes(a ^ b for a, b in zip(data, stream, strict=True))
    tag = hmac.new(key, b"vault:" + nonce + ciphertext, hashlib.sha256).digest()
    return base64.b64encode(nonce + tag + ciphertext).decode("ascii")


def decrypt_value(blob, key):
    raw = base64.b64decode(str(blob))
    nonce = raw[:_NONCE_LEN]
    tag = raw[_NONCE_LEN : _NONCE_LEN + 32]
    ciphertext = raw[_NONCE_LEN + 32 :]
    expected = hmac.new(key, b"vault:" + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("decryption failed: wrong password or corrupted vault")
    stream = _keystream(key, nonce, len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, stream, strict=True)).decode("utf-8")


class SecretVault:
    def __init__(self, path, password, iterations=100000):
        self.conn = sqlite3.connect(str(path))
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS vault_meta (key TEXT PRIMARY KEY, value BLOB)"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS secrets (name TEXT PRIMARY KEY, blob TEXT NOT NULL)"
        )
        self.conn.commit()
        row = self.conn.execute("SELECT value FROM vault_meta WHERE key = 'salt'").fetchone()
        if row is None:
            salt = os.urandom(_SALT_LEN)
            with self.conn:
                self.conn.execute("INSERT INTO vault_meta VALUES ('salt', ?)", (salt,))
        else:
            salt = row[0]
        self.salt = salt
        self.key = derive_key(password, salt, iterations)

    def close(self):
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def set(self, name, value):
        blob = encrypt_value(str(value), self.key)
        with self.conn:
            self.conn.execute("INSERT OR REPLACE INTO secrets VALUES (?, ?)", (str(name), blob))

    def get(self, name):
        row = self.conn.execute("SELECT blob FROM secrets WHERE name = ?", (str(name),)).fetchone()
        if row is None:
            return None
        return decrypt_value(row[0], self.key)

    def delete(self, name):
        with self.conn:
            cursor = self.conn.execute("DELETE FROM secrets WHERE name = ?", (str(name),))
        return (cursor.rowcount or 0) > 0

    def list_names(self):
        return sorted(r[0] for r in self.conn.execute("SELECT name FROM secrets"))
