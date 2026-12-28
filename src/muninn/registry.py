"""Parser registry primitives and parser registration metadata."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, Protocol, TypeVar, cast

from muninn.exceptions import ParserAmbiguityError, ParserNotFoundError
from muninn.os import OS, OperatingSystem, resolve_os

if TYPE_CHECKING:
    from muninn.parser import BaseParser
    from muninn.tags import ParserTag

ParserSource = Literal["built_in", "local"]

_ParserT = TypeVar("_ParserT", bound="BaseParser[object, object]")

_DOC_PLACEHOLDER_RE = re.compile(r"<(?P<name>[a-z0-9-]+)>")
_NAMED_GROUP_TOKEN_RE = re.compile(
    r"^\(\?P<(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)>(?P<body>.+)\)$"
)
_COMPLEX_PATTERN_CHARS = set("()[]{}|?+*")


@dataclass(frozen=True)
class Registration:
    """Decorator-owned parser registration metadata."""

    os: OS
    command: str
    doc_template: str | None = None


class _RegistrableParserClass(Protocol):
    """Parser class protocol with registration metadata attributes."""

    os: OS
    command: str
    _muninn_registrations: list[Registration]


@dataclass(frozen=True)
class CommandSpec:
    """Resolved command registration used by the runtime registry."""

    os: OS
    command_text: str
    match_text: str
    doc_template: str
    parser_cls: type[BaseParser[object, object]]
    source: ParserSource
    is_pattern: bool
    tags: frozenset[ParserTag] = frozenset()
    compiled_pattern: re.Pattern[str] | None = None
    group_names: tuple[str, ...] = ()


@dataclass(frozen=True)
class ParserInfo:
    """Public metadata for a registered parser, used for catalog listing."""

    os: OS
    command_template: str
    tags: frozenset[ParserTag]
    source: ParserSource


@dataclass(frozen=True)
class ParserCandidate:
    """Registered parser candidate with source metadata."""

    parser_cls: type[BaseParser[object, object]]
    source: ParserSource
    command_spec: CommandSpec


def register(
    os: str | OS | type[OperatingSystem],
    command: str,
    *,
    doc_template: str | None = None,
) -> Callable[[type[_ParserT]], type[_ParserT]]:
    """Class decorator that annotates parser classes with registration metadata.

    Stack the decorator to register one parser for several OSes, for example an
    NX-OS parser whose output format also holds on ACI switches. Every
    registration is kept in ``_muninn_registrations``, and the runtime registers
    each one, so the parser resolves for every OS it is registered for.

    ``cls.os`` and ``cls.command`` describe the parser's primary registration,
    which is the first one applied: the decorator written closest to the class.
    Further registrations never overwrite them.
    """
    resolved_os = resolve_os(os)

    def decorator(cls: type[_ParserT]) -> type[_ParserT]:
        if "os" not in vars(cls):
            cls.os = resolved_os
            cls.command = _normalize_command(command)
        registrable_cls = cast(_RegistrableParserClass, cls)
        registrations = []
        if hasattr(registrable_cls, "_muninn_registrations"):
            registrations = list(registrable_cls._muninn_registrations)
        registration = Registration(
            os=resolved_os,
            command=command,
            doc_template=doc_template,
        )
        if registration not in registrations:
            registrations.append(registration)
        registrable_cls._muninn_registrations = registrations
        return cls

    return decorator


class RuntimeRegistry:
    """Runtime-owned parser registry layered over an optional shared base.

    The base holds parsers shared by many runtimes, such as the built-in
    parsers, and is only ever read through this registry. Registrations made
    here never reach the base, so runtimes sharing one base stay isolated.
    """

    def __init__(self, base: RuntimeRegistry | None = None) -> None:
        """Initialize an empty parser registry over an optional read-only base."""
        self._base = base
        self._literal_registry: dict[tuple[OS, str], list[ParserCandidate]] = {}
        self._pattern_registry: dict[OS, list[ParserCandidate]] = {}

    def set_base(self, base: RuntimeRegistry | None) -> None:
        """Layer this registry over ``base``, a registry it reads but never writes."""
        if base is self:
            msg = "A registry cannot use itself as its base"
            raise ValueError(msg)
        self._base = base

    def clear(self) -> None:
        """Clear all registered parser candidates, including the shared base."""
        self._base = None
        self._literal_registry.clear()
        self._pattern_registry.clear()

    def register_parser(
        self,
        os: str | OS | type[OperatingSystem],
        command: str,
        parser_cls: type[BaseParser[object, object]],
        source: ParserSource,
        *,
        doc_template: str | None = None,
    ) -> None:
        """Register a parser class with explicit source metadata."""
        resolved_os = resolve_os(os)
        tags: frozenset[ParserTag] = getattr(parser_cls, "tags", frozenset())

        if source == "built_in" and not tags:
            os_name = resolved_os.value.name
            cls_name = parser_cls.__qualname__
            msg = (
                f"Built-in parser {cls_name!r} for os={os_name!r}, "
                f"command={command!r} must define non-empty tags"
            )
            raise ValueError(msg)

        spec = _build_command_spec(
            os=resolved_os,
            command=command,
            doc_template=doc_template,
            parser_cls=parser_cls,
            source=source,
            tags=tags,
        )

        # Only the primary registration (see ``register``) sets these, so a
        # parser registered for several OSes keeps describing its primary one.
        primary_os = vars(parser_cls).get("os")
        if primary_os is None or primary_os is resolved_os:
            parser_cls.os = resolved_os
            parser_cls.command = spec.doc_template

        candidate = ParserCandidate(
            parser_cls=parser_cls,
            source=source,
            command_spec=spec,
        )

        if spec.is_pattern:
            existing = self._pattern_candidates(resolved_os)
            candidates = self._pattern_registry.setdefault(resolved_os, [])
        else:
            key = (resolved_os, spec.match_text)
            existing = self._literal_candidates(key)
            candidates = self._literal_registry.setdefault(key, [])

        self._add_candidate(existing, candidates, candidate)

    def get_parser_candidates(
        self,
        os: str | OS | type[OperatingSystem],
        command: str,
        source_order: tuple[ParserSource, ...] = ("local", "built_in"),
    ) -> list[ParserCandidate]:
        """Get ordered parser candidates for an OS/command pair."""
        resolved_os = resolve_os(os)
        normalized_command = _normalize_command(command, resolved_os)

        literal_candidates = self._ordered_literal_candidates(
            resolved_os,
            normalized_command,
            source_order,
        )
        if literal_candidates:
            return literal_candidates

        pattern_candidates = self._ordered_pattern_candidates(
            resolved_os,
            normalized_command,
            source_order,
            command,
        )
        if pattern_candidates:
            return pattern_candidates

        raise ParserNotFoundError(resolved_os.value.name, command)

    def list_parsers(self) -> list[tuple[OS, str]]:
        """List all registered parser templates."""
        return [(spec.os, spec.doc_template) for spec in self.list_command_specs()]

    def list_command_specs(self) -> list[CommandSpec]:
        """List all registered command specifications."""
        specs: list[CommandSpec] = (
            self._base.list_command_specs() if self._base is not None else []
        )
        for candidates in self._literal_registry.values():
            specs.extend(candidate.command_spec for candidate in candidates)
        for candidates in self._pattern_registry.values():
            specs.extend(candidate.command_spec for candidate in candidates)
        return specs

    def list_parser_catalog(self) -> list[ParserInfo]:
        """Build a catalog of all registered parsers with metadata."""
        return [
            ParserInfo(
                os=spec.os,
                command_template=spec.doc_template,
                tags=spec.tags,
                source=spec.source,
            )
            for spec in self.list_command_specs()
        ]

    def _literal_candidates(self, key: tuple[OS, str]) -> list[ParserCandidate]:
        own = self._literal_registry.get(key, [])
        if self._base is None:
            return own
        base = self._base._literal_candidates(key)
        return base + own if own else base

    def _pattern_candidates(self, os: OS) -> list[ParserCandidate]:
        own = self._pattern_registry.get(os, [])
        if self._base is None:
            return own
        base = self._base._pattern_candidates(os)
        return base + own if own else base

    def _add_candidate(
        self,
        existing_candidates: list[ParserCandidate],
        candidates: list[ParserCandidate],
        candidate: ParserCandidate,
    ) -> None:
        already_registered = any(
            existing.parser_cls is candidate.parser_cls
            and existing.source == candidate.source
            and existing.command_spec.match_text == candidate.command_spec.match_text
            for existing in existing_candidates
        )
        if already_registered:
            return

        conflicting = next(
            (
                existing
                for existing in existing_candidates
                if existing.source == candidate.source
                and existing.command_spec.match_text
                == candidate.command_spec.match_text
            ),
            None,
        )
        if conflicting is not None:
            source = candidate.source
            os_name = candidate.command_spec.os.value.name
            descriptor = "pattern" if candidate.command_spec.is_pattern else "literal"
            msg = (
                f"Duplicate {descriptor} registration for os={os_name!r}, "
                f"source={source!r}, command={candidate.command_spec.command_text!r}"
            )
            raise ValueError(msg)

        candidates.append(candidate)

    def _ordered_literal_candidates(
        self,
        os: OS,
        normalized_command: str,
        source_order: tuple[ParserSource, ...],
    ) -> list[ParserCandidate]:
        candidates = self._literal_candidates((os, normalized_command))
        if not candidates:
            return []

        ordered: list[ParserCandidate] = []
        for source in source_order:
            ordered.extend(
                candidate for candidate in candidates if candidate.source == source
            )
        return ordered

    def _ordered_pattern_candidates(
        self,
        os: OS,
        normalized_command: str,
        source_order: tuple[ParserSource, ...],
        original_command: str,
    ) -> list[ParserCandidate]:
        candidates = self._pattern_candidates(os)
        if not candidates:
            return []

        ordered: list[ParserCandidate] = []
        for source in source_order:
            matching = [
                candidate
                for candidate in candidates
                if candidate.source == source
                and candidate.command_spec.compiled_pattern is not None
                and candidate.command_spec.compiled_pattern.fullmatch(
                    normalized_command
                )
            ]
            if len(matching) > 1:
                raise ParserAmbiguityError(
                    os.value.name,
                    original_command,
                    [candidate.command_spec.doc_template for candidate in matching],
                )
            if matching:
                return matching

        return ordered


def _build_command_spec(
    *,
    os: OS,
    command: str,
    doc_template: str | None,
    parser_cls: type[BaseParser[object, object]],
    source: ParserSource,
    tags: frozenset[ParserTag] = frozenset(),
) -> CommandSpec:
    collapsed_command = _collapse_command_whitespace(command)
    if not collapsed_command:
        raise ValueError("command must be non-empty")

    if "(?P<" not in collapsed_command:
        normalized_command = _normalize_command(collapsed_command, os)
        template = _resolve_doc_template(
            doc_template=doc_template,
            fallback=normalized_command,
            group_names=(),
        )
        return CommandSpec(
            os=os,
            command_text=command,
            match_text=normalized_command,
            doc_template=template,
            parser_cls=parser_cls,
            source=source,
            is_pattern=False,
            tags=tags,
        )

    runtime_pattern = _normalize_pattern_for_runtime(collapsed_command)
    compiled_pattern = _compile_pattern(runtime_pattern)
    group_names = tuple(compiled_pattern.groupindex)
    template = _resolve_pattern_doc_template(
        runtime_pattern=runtime_pattern,
        group_names=group_names,
        doc_template=doc_template,
    )
    return CommandSpec(
        os=os,
        command_text=command,
        match_text=runtime_pattern,
        doc_template=template,
        parser_cls=parser_cls,
        source=source,
        is_pattern=True,
        tags=tags,
        compiled_pattern=compiled_pattern,
        group_names=group_names,
    )


def _resolve_pattern_doc_template(
    *,
    runtime_pattern: str,
    group_names: tuple[str, ...],
    doc_template: str | None,
) -> str:
    generated_doc_template = _generate_doc_template(runtime_pattern)
    if doc_template is None:
        if generated_doc_template is None:
            msg = (
                "doc_template is required for complex command patterns: "
                f"{runtime_pattern!r}"
            )
            raise ValueError(msg)
        return _resolve_doc_template(
            doc_template=generated_doc_template,
            fallback=generated_doc_template,
            group_names=group_names,
        )

    return _resolve_doc_template(
        doc_template=doc_template,
        fallback=generated_doc_template or runtime_pattern,
        group_names=group_names,
    )


def _resolve_doc_template(
    *,
    doc_template: str | None,
    fallback: str,
    group_names: tuple[str, ...],
) -> str:
    template = (
        fallback if doc_template is None else _collapse_command_whitespace(doc_template)
    )
    if not template:
        raise ValueError("doc_template must be non-empty")

    placeholders = _DOC_PLACEHOLDER_RE.findall(template)
    if len(placeholders) != len(set(placeholders)):
        msg = f"doc_template contains duplicate placeholders: {template!r}"
        raise ValueError(msg)

    placeholder_groups = {placeholder.replace("-", "_") for placeholder in placeholders}
    expected_groups = set(group_names)
    if placeholder_groups != expected_groups:
        msg = (
            "doc_template placeholders must align with named regex groups: "
            f"template={template!r}, groups={sorted(expected_groups)!r}"
        )
        raise ValueError(msg)

    return template


def _generate_doc_template(runtime_pattern: str) -> str | None:
    tokens = runtime_pattern.split()
    template_tokens: list[str] = []
    for token in tokens:
        named_group_match = _NAMED_GROUP_TOKEN_RE.fullmatch(token)
        if named_group_match is not None:
            template_tokens.append(
                _group_name_to_placeholder(named_group_match["name"])
            )
            continue

        if any(char in _COMPLEX_PATTERN_CHARS for char in token) or "\\" in token:
            return None
        template_tokens.append(token.lower())

    return " ".join(template_tokens)


def _group_name_to_placeholder(name: str) -> str:
    return f"<{name.replace('_', '-')}>"


def _compile_pattern(pattern: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise ValueError(f"Invalid command pattern {pattern!r}: {exc}") from exc


def _normalize_pattern_for_runtime(pattern: str) -> str:
    return _strip_optional_anchors(pattern)


def _strip_optional_anchors(pattern: str) -> str:
    stripped = pattern
    if stripped.startswith("^"):
        stripped = stripped[1:]
    if stripped.endswith("$"):
        stripped = stripped[:-1]
    return stripped


def _collapse_command_whitespace(command: str) -> str:
    return " ".join(command.split())


def _normalize_command(command: str, os: OS | None = None) -> str:
    """Normalize a command string for consistent registry lookup."""
    if os is OS.MIKROTIK_ROUTEROS:
        # RouterOS accepts `/ip/address/print` for `ip address print`. Only the
        # first word is a menu path; later words can hold prefixes or names.
        path, *arguments = command.split(maxsplit=1) or [""]
        command = " ".join([path.replace("/", " "), *arguments])
    return _collapse_command_whitespace(command).lower()
