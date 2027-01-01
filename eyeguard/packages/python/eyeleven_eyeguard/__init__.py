"""EyeGuard: sub-millisecond PII masking, secret scanning, and prompt-injection guardrails.

Zero runtime dependencies. No network calls. No persistent storage.
"""

from __future__ import annotations

import asyncio
import inspect
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping
from typing import Any, Dict, Optional, Union

from .patterns import (
    DEFAULT_ENTROPY_THRESHOLD,
    MIN_HIGH_ENTROPY_LENGTH,
    DetectionType,
    InjectionResult,
    detect_candidates,
    luhn_check,
    normalize_custom_terms,
    resolve_overlaps,
    scan_injection,
    shannon_entropy,
)
from .vault import (
    Detection,
    MaskResult,
    MaskVault,
    ProtectCallResult,
    VaultEntry,
    VaultInspection,
)

__version__ = "1.0.0"

LLMFunction = Callable[[str], Union[str, Awaitable[str]]]


class EyeGuard:
    """Privacy guard for AI prompts.

    EyeGuard performs deterministic, local masking and restoration. It never
    makes network calls and never stores mappings outside the MaskVault objects
    you pass in or receive.

    Keyword arguments accept both snake_case (canonical) and camelCase aliases,
    and a single options mapping is accepted for parity with JavaScript:

        EyeGuard(custom_terms=["Project Cedar"], detect_high_entropy=False)
        EyeGuard(customTerms=["Project Cedar"], detectHighEntropy=False)
        EyeGuard({"customTerms": ["Project Cedar"], "detectHighEntropy": False})
    """

    def __init__(
        self,
        custom_terms: Optional[Union[Iterable[str], Mapping[str, Any]]] = None,
        detect_high_entropy: bool = False,
        clear_after_restore: bool = False,
        *,
        customTerms: Optional[Iterable[str]] = None,
        detectHighEntropy: Optional[bool] = None,
        clearAfterRestore: Optional[bool] = None,
    ) -> None:
        # Also accept a single options mapping for parity with the JS API:
        # EyeGuard({"customTerms": [...], "detectHighEntropy": True}).
        if isinstance(custom_terms, Mapping):
            options = custom_terms
            if customTerms is None:
                if "customTerms" in options:
                    customTerms = options["customTerms"]
                elif "custom_terms" in options:
                    customTerms = options["custom_terms"]
            if detectHighEntropy is None:
                if "detectHighEntropy" in options:
                    detectHighEntropy = options["detectHighEntropy"]
                elif "detect_high_entropy" in options:
                    detectHighEntropy = options["detect_high_entropy"]
            if clearAfterRestore is None:
                if "clearAfterRestore" in options:
                    clearAfterRestore = options["clearAfterRestore"]
                elif "clear_after_restore" in options:
                    clearAfterRestore = options["clear_after_restore"]
            custom_terms = None

        if customTerms is not None:
            if custom_terms is not None:
                raise TypeError("Specify custom_terms or customTerms, not both")
            custom_terms = customTerms
        if detectHighEntropy is not None:
            detect_high_entropy = detectHighEntropy
        if clearAfterRestore is not None:
            clear_after_restore = clearAfterRestore

        if not isinstance(detect_high_entropy, bool):
            raise TypeError("detect_high_entropy must be a boolean")
        if not isinstance(clear_after_restore, bool):
            raise TypeError("clear_after_restore must be a boolean")

        self._custom_terms = normalize_custom_terms(custom_terms)
        self._detect_high_entropy = detect_high_entropy
        self._clear_after_restore = clear_after_restore

    @property
    def options(self) -> Dict[str, Any]:
        """Return a copy of the resolved options."""
        return {
            "customTerms": list(self._custom_terms),
            "detectHighEntropy": self._detect_high_entropy,
            "clearAfterRestore": self._clear_after_restore,
        }

    def __repr__(self) -> str:
        return "EyeGuard(custom_terms={}, detect_high_entropy={}, clear_after_restore={})".format(
            len(self._custom_terms),
            self._detect_high_entropy,
            self._clear_after_restore,
        )

    def mask(
        self,
        text: str,
        session_vault: Optional[MaskVault] = None,
        *,
        sessionVault: Optional[MaskVault] = None,
    ) -> MaskResult:
        """Mask sensitive values in text.

        Pass the same session_vault across calls to keep identical values mapped
        to the same placeholder and to continue category numbering.
        """
        if sessionVault is not None:
            if session_vault is not None:
                raise TypeError("Specify session_vault or sessionVault, not both")
            session_vault = sessionVault

        if not isinstance(text, str):
            raise TypeError("text must be a string")
        vault = MaskVault() if session_vault is None else session_vault
        if not isinstance(vault, MaskVault):
            raise TypeError("session_vault must be a MaskVault")

        candidates = detect_candidates(
            text,
            custom_terms=self._custom_terms,
            detect_high_entropy=self._detect_high_entropy,
        )
        selected = resolve_overlaps(candidates)

        detections = []
        counts: Dict[str, int] = {}
        chunks = []
        cursor = 0

        for candidate in selected:
            value = text[candidate.start : candidate.end]
            placeholder = vault.mask(value, candidate.type)
            detections.append(
                Detection(
                    type=candidate.type,
                    value=value,
                    placeholder=placeholder,
                    start=candidate.start,
                    end=candidate.end,
                    rule=candidate.rule,
                )
            )
            counts[candidate.type] = counts.get(candidate.type, 0) + 1
            chunks.append(text[cursor : candidate.start])
            chunks.append(placeholder)
            cursor = candidate.end

        chunks.append(text[cursor:])
        return MaskResult(
            masked_text="".join(chunks),
            detections=detections,
            counts=counts,
            vault=vault,
        )

    def restore(
        self,
        text: str,
        vault: MaskVault,
        clear_after_restore: Optional[Union[bool, Mapping[str, Any]]] = None,
        *,
        clearAfterRestore: Optional[bool] = None,
    ) -> str:
        """Restore placeholders in an AI response using the supplied vault.

        If clear_after_restore is omitted, the guard-level clear_after_restore
        option applies (default: False).
        """
        # Accept {"clearAfterRestore": bool} / {"clear_after_restore": bool}
        # as the third positional argument for parity with the JS API.
        if isinstance(clear_after_restore, Mapping):
            options = clear_after_restore
            mapped = options.get("clear_after_restore")
            if mapped is None:
                mapped = options.get("clearAfterRestore")
            if (
                clearAfterRestore is not None
                and mapped is not None
                and mapped != clearAfterRestore
            ):
                raise TypeError(
                    "Specify clear_after_restore or clearAfterRestore, not both"
                )
            if clearAfterRestore is None:
                clearAfterRestore = mapped
            clear_after_restore = None

        if clearAfterRestore is not None:
            if clear_after_restore is not None:
                raise TypeError(
                    "Specify clear_after_restore or clearAfterRestore, not both"
                )
            clear_after_restore = clearAfterRestore

        if not isinstance(text, str):
            raise TypeError("text must be a string")
        if not isinstance(vault, MaskVault):
            raise TypeError("vault must be a MaskVault")
        if clear_after_restore is not None and not isinstance(
            clear_after_restore, bool
        ):
            raise TypeError("clear_after_restore must be a boolean")

        should_clear = (
            self._clear_after_restore
            if clear_after_restore is None
            else clear_after_restore
        )
        try:
            return vault.restore(text)
        finally:
            if should_clear:
                vault.clear()

    def protect_call(
        self,
        prompt: str,
        llm_fn: LLMFunction,
        options: Optional[Mapping[str, Any]] = None,
    ) -> ProtectCallResult:
        """Mask prompt -> call llm_fn(masked) -> restore output -> wipe vault.

        The vault is cleared even when llm_fn raises or returns a non-string.
        """
        return protect_call(self, prompt, llm_fn, options)

    async def protect_call_async(
        self,
        prompt: str,
        llm_fn: LLMFunction,
        options: Optional[Mapping[str, Any]] = None,
    ) -> ProtectCallResult:
        """Async variant of protect_call() for async LLM clients."""
        return await protect_call_async(self, prompt, llm_fn, options)

    def scan_injection(self, text: str) -> InjectionResult:
        """Deterministic prompt-injection / jailbreak pre-filter."""
        return scan_injection(text)

    # camelCase aliases for parity with the JavaScript package
    protectCall = protect_call
    protectCallAsync = protect_call_async
    scanInjection = scan_injection


def create_guard(
    custom_terms: Optional[Union[Iterable[str], Mapping[str, Any]]] = None,
    detect_high_entropy: bool = False,
    clear_after_restore: bool = False,
    **aliases: Any,
) -> EyeGuard:
    """Factory equivalent to EyeGuard(...)."""
    return EyeGuard(
        custom_terms,
        detect_high_entropy,
        clear_after_restore,
        **aliases,
    )


def _session_vault_from_options(
    options: Optional[Mapping[str, Any]],
) -> Optional[MaskVault]:
    if options is None:
        return None
    if not isinstance(options, Mapping):
        raise TypeError("options must be a mapping or None")
    snake = options.get("session_vault")
    camel = options.get("sessionVault")
    if snake is not None and camel is not None and snake is not camel:
        raise TypeError("Specify session_vault or sessionVault, not both")
    value = snake if snake is not None else camel
    if value is None:
        return None
    if not isinstance(value, MaskVault):
        raise TypeError("options.session_vault must be a MaskVault")
    return value


def _resolve_awaitable(awaitable: Awaitable[Any]) -> Any:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        async def wait() -> Any:
            return await awaitable

        return asyncio.run(wait())
    if inspect.iscoroutine(awaitable):
        awaitable.close()
    raise RuntimeError(
        "llm_fn returned an awaitable inside a running event loop; "
        "use 'await guard.protect_call_async(...)' instead"
    )


def protect_call(
    guard: EyeGuard,
    prompt: str,
    llm_fn: LLMFunction,
    options: Optional[Mapping[str, Any]] = None,
) -> ProtectCallResult:
    """One-shot privacy middleware for any LLM.

    prompt -> mask -> llm_fn(masked_prompt) -> restore -> clear vault

    Works with synchronous LLM functions. If llm_fn returns an awaitable and no
    event loop is running, it is resolved automatically. Inside a running event
    loop, use protect_call_async() instead.
    """
    if not isinstance(prompt, str):
        raise TypeError("prompt must be a string")
    if not callable(llm_fn):
        raise TypeError("llm_fn must be callable")

    existing_vault = _session_vault_from_options(options)
    vault = existing_vault if existing_vault is not None else MaskVault()
    started_at = time.perf_counter()

    try:
        masked = guard.mask(prompt, session_vault=vault)
        raw = llm_fn(masked.masked_text)
        if inspect.isawaitable(raw):
            raw = _resolve_awaitable(raw)
        if not isinstance(raw, str):
            raise TypeError("llm_fn must return a string")

        output = vault.restore(raw)
        latency_ms = (time.perf_counter() - started_at) * 1000.0
        return ProtectCallResult(
            output=output,
            masked_prompt=masked.masked_text,
            detections=masked.detections,
            latency_ms=latency_ms,
        )
    finally:
        vault.clear()


async def protect_call_async(
    guard: EyeGuard,
    prompt: str,
    llm_fn: LLMFunction,
    options: Optional[Mapping[str, Any]] = None,
) -> ProtectCallResult:
    """Async version of protect_call() for async LLM clients."""
    if not isinstance(prompt, str):
        raise TypeError("prompt must be a string")
    if not callable(llm_fn):
        raise TypeError("llm_fn must be callable")

    existing_vault = _session_vault_from_options(options)
    vault = existing_vault if existing_vault is not None else MaskVault()
    started_at = time.perf_counter()

    try:
        masked = guard.mask(prompt, session_vault=vault)
        raw = llm_fn(masked.masked_text)
        if inspect.isawaitable(raw):
            raw = await raw
        if not isinstance(raw, str):
            raise TypeError("llm_fn must return a string")

        output = vault.restore(raw)
        latency_ms = (time.perf_counter() - started_at) * 1000.0
        return ProtectCallResult(
            output=output,
            masked_prompt=masked.masked_text,
            detections=masked.detections,
            latency_ms=latency_ms,
        )
    finally:
        vault.clear()


# camelCase aliases for parity with the JavaScript package
createGuard = create_guard
protectCall = protect_call
protectCallAsync = protect_call_async
scanInjection = scan_injection
luhnCheck = luhn_check
shannonEntropy = shannon_entropy

__all__ = [
    "DEFAULT_ENTROPY_THRESHOLD",
    "MIN_HIGH_ENTROPY_LENGTH",
    "Detection",
    "DetectionType",
    "EyeGuard",
    "InjectionResult",
    "LLMFunction",
    "MaskResult",
    "MaskVault",
    "ProtectCallResult",
    "VaultEntry",
    "VaultInspection",
    "__version__",
    "createGuard",
    "create_guard",
    "luhnCheck",
    "luhn_check",
    "protectCall",
    "protectCallAsync",
    "protect_call",
    "protect_call_async",
    "scanInjection",
    "scan_injection",
    "shannonEntropy",
    "shannon_entropy",
]
