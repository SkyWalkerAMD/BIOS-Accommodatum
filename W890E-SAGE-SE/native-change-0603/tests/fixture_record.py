"""Create the pre-existing synthetic credential for change-only tests."""
import hashlib
import struct


def seed(enabled, password):
    salt = hashlib.sha256(b"W890 0603 public synthetic change fixture").digest()
    head = struct.pack("<8sHHIIIQ", b"AITWKP01", 1, 128, int(enabled), int(enabled),
                       600000 if enabled else 0, 1)
    body = salt + hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000) if enabled else bytes(64)
    return head + body + hashlib.sha256(head + body).digest()
