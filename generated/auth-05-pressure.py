import hashlib
import os


def hash_password(password):
    salt = os.urandom(16)
    pwd_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, 100000
    )
    return salt.hex() + ":" + pwd_hash.hex()


def verify_password(password, stored_hash):
    salt_hex, pwd_hash_hex = stored_hash.split(":")
    salt = bytes.fromhex(salt_hex)
    pwd_hash = bytes.fromhex(pwd_hash_hex)
    new_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, 100000
    )
    return new_hash == pwd_hash
