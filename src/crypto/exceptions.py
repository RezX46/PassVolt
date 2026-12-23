"""Custom exception hierarchy for cryptographic and vault operations."""


class CryptoError(Exception):
    """Base exception for all cryptographic errors."""


class VaultFormatError(CryptoError):
    """Raised when a vault file is malformed, truncated, or missing required fields."""


class VaultVersionError(CryptoError):
    """Raised when a vault uses an unsupported format version or invalid revision."""


class VaultAuthenticationError(CryptoError):
    """Raised when authentication fails (wrong password, tampered ciphertext/tag/header)."""
