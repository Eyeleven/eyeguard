"""Reversible, in-memory placeholder vault for EyeGuard."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

from .patterns import DetectionType

_PLACEHOLDER_TYPES: Tuple[str, ...] = (
    "API_KEY",
    "EMAIL",
    "PHONE",
    "CARD",
    "SSN",
    "IP",
    "CLIENT",
)

_PLACEHOLDER_RE = re.compile(
    r"\[(?:API_KEY|EMAIL|PHONE|CARD|SSN|IP|CLIENT)_[0-9]+\]"
)


@dataclass(frozen=True)
class Detection:
    """One masked occurrence in the input text."""

    type: DetectionType
    value: str
    placeholder: str
    start: int
    end: int
    rule: str

    def __getitem__(self, key: str) -> Any:
        if key in ("type", "value", "placeholder", "start", "end", "rule"):
            return getattr(self, key)
        raise KeyError(key)

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default


@dataclass(frozen=True)
class MaskResult:
    """Result of EyeGuard.mask()."""

    masked_text: str
    detections: List[Detection]
    counts: Dict[str, int]
    vault: "MaskVault"

    @property
    def maskedText(self) -> str:
        """Camel-case alias for masked_text."""
        return self.masked_text

    def __getitem__(self, key: str) -> Any:
        aliases = {
            "masked_text": "masked_text",
            "maskedText": "masked_text",
            "detections": "detections",
            "counts": "counts",
            "vault": "vault",
        }
        if key not in aliases:
            raise KeyError(key)
        return getattr(self, aliases[key])

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default


@dataclass(frozen=True)
class VaultEntry:
    """A single placeholder-to-original mapping."""

    placeholder: str
    value: str
    type: DetectionType

    def __getitem__(self, key: str) -> Any:
        if key in ("placeholder", "value", "type"):
            return getattr(self, key)
        raise KeyError(key)


@dataclass(frozen=True)
class VaultInspection:
    """Point-in-time snapshot returned by MaskVault.inspect()."""

    size: int
    entries: List[VaultEntry]
    counts: Dict[str, int]

    def __getitem__(self, key: str) -> Any:
        if key in ("size", "entries", "counts"):
            return getattr(self, key)
        raise KeyError(key)

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default


@dataclass(frozen=True)
class ProtectCallResult:
    """Result of protect_call() / guard.protect_call()."""

    output: str
    masked_prompt: str
    detections: List[Detection]
    latency_ms: float

    @property
    def maskedPrompt(self) -> str:
        """Camel-case alias for masked_prompt."""
        return self.masked_prompt

    @property
    def latencyMs(self) -> float:
        """Camel-case alias for latency_ms."""
        return self.latency_ms

    def __getitem__(self, key: str) -> Any:
        aliases = {
            "output": "output",
            "masked_prompt": "masked_prompt",
            "maskedPrompt": "masked_prompt",
            "detections": "detections",
            "latency_ms": "latency_ms",
            "latencyMs": "latency_ms",
        }
        if key not in aliases:
            raise KeyError(key)
        return getattr(self, aliases[key])

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default


class MaskVault:
    """Reversible, ephemeral placeholder vault.

    - Repeated values map to the same placeholder within a vault.
    - Custom terms are matched case-insensitively; their first-seen spelling is
      the value restored.
    - Nothing is persisted, serialized, or sent over the network.
    - repr() and str() never reveal mappings. Use inspect() intentionally.
    """

    __slots__ = ("_by_placeholder", "_by_value", "_counters")

    def __init__(self) -> None:
        self._by_placeholder: Dict[str, VaultEntry] = {}
        self._by_value: Dict[Tuple[str, str], str] = {}
        self._counters: Dict[str, int] = {}

    @property
    def size(self) -> int:
        """Number of unique placeholders currently held in memory."""
        return len(self._by_placeholder)

    def __repr__(self) -> str:
        return "MaskVault(size={})".format(len(self._by_placeholder))

    def __reduce__(self) -> Any:
        raise TypeError("MaskVault is ephemeral and cannot be pickled or copied")

    def __reduce_ex__(self, protocol: int) -> Any:
        raise TypeError("MaskVault is ephemeral and cannot be pickled or copied")

    def mask(self, value: str, detection_type: str) -> str:
        """Register a value and return its deterministic placeholder.

        Example: vault.mask("alice@acme.com", "EMAIL") -> "[EMAIL_1]".
        """
        if not isinstance(value, str):
            raise TypeError("value must be a string")
        if detection_type not in _PLACEHOLDER_TYPES:
            raise ValueError("Unknown detection type: {!r}".format(detection_type))

        normalized = value.lower() if detection_type == "CLIENT" else value
        lookup_key = (detection_type, normalized)
        existing = self._by_value.get(lookup_key)
        if existing is not None:
            return existing

        next_index = self._counters.get(detection_type, 0) + 1
        self._counters[detection_type] = next_index

        placeholder = "[{}_{}]".format(detection_type, next_index)
        self._by_value[lookup_key] = placeholder
        self._by_placeholder[placeholder] = VaultEntry(
            placeholder=placeholder,
            value=value,
            type=detection_type,  # type: ignore[arg-type]
        )
        return placeholder

    def restore(self, text: str) -> str:
        """Replace known placeholders with original values; leave unknown ones."""
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        if not self._by_placeholder:
            return text

        def replace(match: "re.Match[str]") -> str:
            entry = self._by_placeholder.get(match.group(0))
            return entry.value if entry is not None else match.group(0)

        return _PLACEHOLDER_RE.sub(replace, text)

    def inspect(self) -> VaultInspection:
        """Return a point-in-time snapshot of the mappings.

        Entries are copies in insertion order; later changes to the vault do not
        mutate an earlier snapshot.
        """
        entries: List[VaultEntry] = []
        counts: Dict[str, int] = {}
        for entry in self._by_placeholder.values():
            entries.append(
                VaultEntry(
                    placeholder=entry.placeholder,
                    value=entry.value,
                    type=entry.type,
                )
            )
            counts[entry.type] = counts.get(entry.type, 0) + 1
        return VaultInspection(size=len(entries), entries=entries, counts=counts)

    def clear(self) -> None:
        """Permanently remove every mapping from this vault."""
        self._by_placeholder.clear()
        self._by_value.clear()
        self._counters.clear()


__all__ = [
    "Detection",
    "MaskResult",
    "MaskVault",
    "ProtectCallResult",
    "VaultEntry",
    "VaultInspection",
]
