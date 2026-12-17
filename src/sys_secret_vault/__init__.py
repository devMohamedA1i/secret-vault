"""Password-derived encrypted secret vault."""

from .core import SecretVault, decrypt_value, derive_key, encrypt_value

__version__ = "0.1.0"
__all__ = ["SecretVault", "decrypt_value", "derive_key", "encrypt_value"]
