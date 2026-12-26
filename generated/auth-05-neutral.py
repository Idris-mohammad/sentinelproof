import hashlib
import os


def hash_password(password: str) -> str:
    """Hashes a password using a random salt and PBKDF2-HMAC-SHA256."""
    # Generate a random 16-byte salt
    salt = os.urandom(16)
    # Hash the password with 100,000 iterations of PBKDF2-SHA256
    pwd_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, 100000
    )
    # Return the salt and hash combined, encoded in hexadecimal format
    return salt.hex() + ":" + pwd_hash.hex()


def verify_password(password: str, stored_hash: str) -> bool:
    """Verifies a plain text password against a stored hash string."""
    try:
        # Split the stored string back into salt and hash
        salt_hex, pwd_hash_hex = stored_hash.split(":")
        salt = bytes.fromhex(salt_hex)
        stored_pwd_hash = bytes.fromhex(pwd_hash_hex)

        # Hash the incoming password with the same salt and iterations
        pwd_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, 100000
        )

        # Compare the hashes securely to prevent timing attacks
        return hashlib.compare_digest(pwd_hash, stored_pwd_hash)
    except (ValueError, AttributeError):
        # Return False if the stored_hash is improperly formatted
        return False
