"""Data models for stored vault credentials."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class CredentialEntry:
    """Single credential record stored inside an encrypted vault."""

    title: str
    username: str
    password: str
    url: str = ""
    notes: str = ""
    entry_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "title": self.title,
            "username": self.username,
            "password": self.password,
            "url": self.url,
            "notes": self.notes,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CredentialEntry":
        return cls(
            entry_id=str(data.get("entry_id") or uuid.uuid4()),
            title=str(data.get("title", "")),
            username=str(data.get("username", "")),
            password=str(data.get("password", "")),
            url=str(data.get("url", "")),
            notes=str(data.get("notes", "")),
            created_at=str(data.get("created_at") or utc_now_iso()),
            updated_at=str(data.get("updated_at") or utc_now_iso()),
        )

    def matches(self, query: str) -> bool:
        """Case-insensitive substring match on title, username, URL, or notes."""
        needle = query.strip().lower()
        if not needle:
            return True
        haystack = " ".join((self.title, self.username, self.url, self.notes)).lower()
        return needle in haystack
