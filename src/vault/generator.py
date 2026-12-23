"""CSPRNG password generator built on Python's secrets module."""

from __future__ import annotations

import secrets
import string
from dataclasses import dataclass

AMBIGUOUS_CHARS = set("Il1O0|`'\"")
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?"


@dataclass(frozen=True)
class PasswordOptions:
    """Configuration for generated passwords."""

    length: int = 20
    use_upper: bool = True
    use_lower: bool = True
    use_digits: bool = True
    use_symbols: bool = True
    exclude_ambiguous: bool = False


def generate_password(options: PasswordOptions | None = None) -> str:
    """Generate a cryptographically secure random password satisfying all enabled classes."""
    opts = options or PasswordOptions()
    if not (8 <= opts.length <= 128):
        raise ValueError("Password length must be between 8 and 128 characters.")

    pools: list[str] = []
    if opts.use_upper:
        pools.append(string.ascii_uppercase)
    if opts.use_lower:
        pools.append(string.ascii_lowercase)
    if opts.use_digits:
        pools.append(string.digits)
    if opts.use_symbols:
        pools.append(SYMBOLS)

    if not pools:
        raise ValueError("At least one character set must be selected.")

    if opts.exclude_ambiguous:
        pools = ["".join(ch for ch in pool if ch not in AMBIGUOUS_CHARS) for pool in pools]
        pools = [pool for pool in pools if pool]

    if opts.length < len(pools):
        raise ValueError("Password length is shorter than the number of selected character sets.")

    # Guarantee at least one character from each enabled class
    chars = [secrets.choice(pool) for pool in pools]
    combined_pool = "".join(pools)
    chars.extend(secrets.choice(combined_pool) for _ in range(opts.length - len(chars)))

    # Cryptographically secure Fisher-Yates shuffle
    rng = secrets.SystemRandom()
    rng.shuffle(chars)
    return "".join(chars)
