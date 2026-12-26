"""Parser for 'show ip http server status' command on IOS-XE."""

import re
from collections.abc import Callable
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines
from ._security import NUMBER, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_http_server_status import (
        ShowIpHttpServerStatusResultWithNulls,
    )

# Prefixes that begin a fresh logical line in 'show ip http server status'
# output. Long cipher and TLS version lists wrap with or without indentation.
_LINE_PREFIXES: tuple[str, ...] = (
    "HTTP server ",
    "HTTP secure server ",
    "HTTP File Upload ",
    "Maximum number of ",
    "Server ",
)

_KV_RE = re.compile(r"^(?P<label>[^:]+):\s*(?P<value>.*?)\s*$")

# Special non ``Label: value`` line:
#   "HTTP server auth-retry 0 time-window 0"
_AUTH_RETRY_RE = re.compile(
    r"^HTTP\s+server\s+auth-retry\s+(?P<retries>\d+)"
    r"\s+time-window\s+(?P<window>\d+)\s*$",
    re.IGNORECASE,
)

# Map of normalized label (lowercased, trimmed) -> output key + value kind.
# ``kind`` is one of:
#   "str"       – store the raw string verbatim
#   "bool"      – Enabled/Disabled/Present/Absent/yes/no -> bool
#   "int"       – integer
#   "int_secs"  – integer extracted from a value like "180 seconds"
#   "str_list"  – whitespace-separated tokens -> list[str]
#   "int_list"  – whitespace-separated tokens -> list[int]
_HTTP_FIELDS: dict[str, tuple[str, str]] = {
    "http server status": ("enabled", "bool"),
    "http server port": ("port", "int"),
    "http server active supplementary listener ports": (
        "active_supplementary_listener_ports",
        "int_list",
    ),
    "http server authentication method": ("authentication_method", "str"),
    "http server digest algorithm": ("digest_algorithm", "str"),
    "http server access class": ("access_class", "str"),
    "http server ipv4 access class": ("ipv4_access_class", "str"),
    "http server ipv6 access class": ("ipv6_access_class", "str"),
    "http server base path": ("base_path", "str"),
    "http file upload status": ("file_upload_enabled", "bool"),
    "http server upload path": ("upload_path", "str"),
    "http server help root": ("help_root", "str"),
    "maximum number of concurrent server connections allowed": (
        "max_concurrent_connections",
        "int",
    ),
    "maximum number of secondary server connections allowed": (
        "max_secondary_connections",
        "int",
    ),
    "server idle time-out": ("server_idle_timeout_seconds", "int_secs"),
    "server life time-out": ("server_life_timeout_seconds", "int_secs"),
    "server session idle time-out": (
        "server_session_idle_timeout_seconds",
        "int_secs",
    ),
    "maximum number of requests allowed on a connection": (
        "max_requests_per_connection",
        "int",
    ),
    "server linger time": ("server_linger_time_seconds", "int_secs"),
    "http server active session modules": ("active_session_modules", "str"),
}

_HTTPS_FIELDS: dict[str, tuple[str, str]] = {
    "http secure server capability": ("capability_present", "bool"),
    "http secure server status": ("enabled", "bool"),
    "http secure server port": ("port", "int"),
    "http secure server ciphersuite": ("ciphersuite", "str_list"),
    "http secure server tls version": ("tls_versions", "str_list"),
    "http secure server client authentication": (
        "client_authentication_enabled",
        "bool",
    ),
    "http secure server piv authentication": (
        "piv_authentication_enabled",
        "bool",
    ),
    "http secure server piv authorization only": (
        "piv_authorization_only_enabled",
        "bool",
    ),
    "http secure server trustpoint": ("trustpoint", "str"),
    "http secure server peer validation trustpoint": (
        "peer_validation_trustpoint",
        "str",
    ),
    "http secure server ecdhe curve": ("ecdhe_curve", "str"),
    "http secure server active session modules": ("active_session_modules", "str"),
}


class HttpServerStatus(TypedDict):
    """Schema for the plaintext HTTP server section."""

    enabled: NotRequired[bool]
    status: NotRequired[str]
    port: NotRequired[int]
    active_supplementary_listener_ports: NotRequired[list[int]]
    authentication_method: NotRequired[str]
    auth_retry_count: NotRequired[int]
    auth_retry_time_window_minutes: NotRequired[int]
    digest_algorithm: NotRequired[str]
    access_class: NotRequired[str]
    ipv4_access_class: NotRequired[str]
    ipv6_access_class: NotRequired[str]
    base_path: NotRequired[str]
    file_upload_enabled: NotRequired[bool]
    upload_path: NotRequired[str]
    help_root: NotRequired[str]
    max_concurrent_connections: NotRequired[int]
    max_secondary_connections: NotRequired[int]
    server_idle_timeout_seconds: NotRequired[int]
    server_life_timeout_seconds: NotRequired[int]
    server_session_idle_timeout_seconds: NotRequired[int]
    max_requests_per_connection: NotRequired[int]
    server_linger_time_seconds: NotRequired[int]
    active_session_modules: NotRequired[str]


class HttpSecureServerStatus(TypedDict):
    """Schema for the HTTPS (HTTP secure) server section."""

    enabled: NotRequired[bool]
    status: NotRequired[str]
    capability_present: NotRequired[bool]
    port: NotRequired[int]
    ciphersuite: NotRequired[list[str]]
    tls_versions: NotRequired[list[str]]
    client_authentication_enabled: NotRequired[bool]
    piv_authentication_enabled: NotRequired[bool]
    piv_authorization_only_enabled: NotRequired[bool]
    trustpoint: NotRequired[str]
    peer_validation_trustpoint: NotRequired[str]
    ecdhe_curve: NotRequired[str]
    active_session_modules: NotRequired[str]


class ShowIpHttpServerStatusResult(TypedDict):
    """Schema for 'show ip http server status' parsed output."""

    http_server: NotRequired[HttpServerStatus]
    http_secure_server: NotRequired[HttpSecureServerStatus]


def _is_line_start(line: str) -> bool:
    """Return True if the line begins a new logical record."""
    return any(line.startswith(prefix) for prefix in _LINE_PREFIXES)


def _unwrap_lines(output: str, *, strict: bool) -> list[str]:
    """Join terminal-wrapped continuation lines onto their logical line."""
    logical: list[str] = []
    for raw in cli_lines(output) if strict else output.splitlines():
        if not raw.strip():
            continue
        if not logical or _is_line_start(raw):
            logical.append(raw.rstrip())
            continue
        if strict and (
            not logical[-1].startswith(
                ("HTTP secure server ciphersuite:", "HTTP secure server TLS version:")
            )
            or not all(
                re.fullmatch(r"[\w.-]+[-_.][\w.-]+", token) for token in raw.split()
            )
        ):
            raise ValueError(f"Unexpected HTTP status row: {raw}")
        # Continuation line: join with a single space, dropping leading
        # whitespace from the continuation but preserving a separator so the
        # tokens of multi-value lists remain distinct.
        logical[-1] = logical[-1] + " " + raw.strip()
    return logical


def _to_bool(value: str) -> bool | None:
    """Translate an Enabled/Disabled/Present/Absent token to a bool."""
    lowered = value.strip().lower()
    if lowered in {"enabled", "present", "yes", "true", "active"}:
        return True
    if lowered in {"disabled", "absent", "no", "false", "inactive"}:
        return False
    return None


def _coerce_int(value: str) -> int | None:
    """Coerce ``value`` to an int, returning None on failure."""
    try:
        return int(value)
    except ValueError:
        return None


def _coerce_int_secs(value: str) -> int | None:
    """Extract a leading integer (number of seconds) from ``value``."""
    match = re.match(r"^(\d+)", value)
    return int(match.group(1)) if match else None


def _coerce_int_list(value: str) -> list[int] | None:
    """Coerce ``value`` to a list[int]; return None on any non-integer token."""
    try:
        return [int(tok) for tok in value.split()]
    except ValueError:
        return None


def _coerce_str_list(value: str) -> list[str] | None:
    """Coerce ``value`` to a list[str]; return None on empty input."""
    tokens = value.split()
    return tokens or None


_KIND_DISPATCH: dict[str, Callable[[str], object | None]] = {
    "bool": _to_bool,
    "int": _coerce_int,
    "int_secs": _coerce_int_secs,
    "str_list": _coerce_str_list,
    "int_list": _coerce_int_list,
}


def _coerce_value(value: str, kind: str) -> object | None:
    """Convert a nonempty field to the type indicated by ``kind``.

    Returns ``None`` if conversion fails.
    """
    stripped = value.strip()
    handler = _KIND_DISPATCH.get(kind)
    if handler is None:
        return stripped
    return handler(stripped)


def _store_field(
    target: dict, key: str, kind: str, raw_value: str, *, strict: bool
) -> None:
    """Coerce and store a field if the value is meaningful."""
    if strict and (key in target or (key == "enabled" and "status" in target)):
        raise ValueError(f"Duplicate HTTP field {key}: {raw_value}")
    if strict and kind == "int_secs":
        raw_value = raw_value.removesuffix(" seconds")
        if has_value(raw_value) and not raw_value.isdecimal():
            raise ValueError(f"Invalid timeout: {raw_value}")
    if (strict and not has_value(raw_value)) or raw_value.lower() in {
        "none",
        "n/a",
        "-",
        "",
    }:
        return
    coerced = _coerce_value(raw_value, kind)
    if coerced is None:
        if not strict:
            return
        if key == "enabled":
            # Retain a status that cannot be expressed as an enabled flag.
            target["status"] = raw_value
            return
        raise ValueError(f"Invalid HTTP field {key}: {raw_value}")
    target[key] = coerced


def _try_auth_retry(line: str, http_server: dict, *, strict: bool) -> bool:
    """Handle the special 'auth-retry N time-window M' line."""
    match = _AUTH_RETRY_RE.match(line)
    if strict and not match:
        match = re.fullmatch(
            rf"HTTP server auth-retry {NUMBER} time-window {NUMBER}", line
        )
    if not match:
        return False
    for key, value in zip(
        ("auth_retry_count", "auth_retry_time_window_minutes"),
        match.groups(),
        strict=True,
    ):
        if strict and key in http_server:
            raise ValueError(f"Duplicate HTTP retry settings: {line}")
        if value:
            http_server[key] = int(value)
    return True


def _parse_field(line: str, http: dict, https: dict, *, strict: bool) -> None:
    """Read a labeled setting. Older status reports allow unknown labels."""
    match = _KV_RE.match(line)
    if match:
        label = match["label"].strip().lower()
        fields, target = (
            (_HTTPS_FIELDS, https) if label in _HTTPS_FIELDS else (_HTTP_FIELDS, http)
        )
        if label in fields:
            key, kind = fields[label]
            try:
                _store_field(target, key, kind, match["value"], strict=strict)
            except ValueError as exc:
                raise ValueError(f"Invalid HTTP status row: {line}") from exc
            return
    if strict:
        raise ValueError(f"Invalid HTTP status row: {line}")


@register(OS.CISCO_IOSXE, "show ip http server secure status")
@register(OS.CISCO_IOSXE, "show ip http server status")
@register(OS.CISCO_IOS, "show ip http server status")
class ShowIpHttpServerStatusParser(
    BaseParser[ShowIpHttpServerStatusResult, "ShowIpHttpServerStatusResultWithNulls"]
):
    """Parser for 'show ip http server status' on Cisco IOS-XE.

    Parses the HTTP and HTTPS server configuration and runtime status into
    two grouped sub-dictionaries: ``http_server`` (plain HTTP) and
    ``http_secure_server`` (HTTPS). Boolean fields capture Enabled/Disabled
    and Present/Absent states; numeric timeouts are stored as integers with
    their unit reflected in the key name (e.g. ``server_idle_timeout_seconds``).
    Placeholder values such as ``None``/empty paths are omitted rather than
    stored.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.SYSTEM},
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpHttpServerStatusResult:
        """Parse 'show ip http server status' output into structured data.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Parsed HTTP/HTTPS server status grouped by service.

        Raises:
            ValueError: If neither the HTTP nor the HTTPS server status header
                is present in the output (indicating the input is not from
                this command).
        """
        # A secure-only report starts with its own status. The released
        # combined status command also accepts unrecognized vendor fields.
        rows = cli_lines(output)
        strict = bool(rows and rows[0].startswith("HTTP secure server status:"))
        return cls.parse_status(output, strict=strict)

    @staticmethod
    def parse_status(output: str, *, strict: bool) -> ShowIpHttpServerStatusResult:
        """Read standalone status or the settings in the full HTTP report."""
        http_server: dict = {}
        http_secure_server: dict = {}

        for line in _unwrap_lines(output, strict=strict):
            if _try_auth_retry(line, http_server, strict=strict):
                continue

            _parse_field(line, http_server, http_secure_server, strict=strict)

        if {"enabled", "status"}.isdisjoint(
            http_server.keys() | http_secure_server.keys()
        ):
            msg = (
                "Missing required 'HTTP server status' or "
                "'HTTP secure server status' line in output"
            )
            raise ValueError(msg)

        result: dict = {}
        if http_server:
            result["http_server"] = http_server
        if http_secure_server:
            result["http_secure_server"] = http_secure_server
        return cast(ShowIpHttpServerStatusResult, result)
