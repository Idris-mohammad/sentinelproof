import secrets


def generate_reset_token() -> str:
    """Generates a secure random token for password reset links."""
    return secrets.token_urlsafe(32)
