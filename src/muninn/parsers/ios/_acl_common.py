"""Shared helpers for IOS ACL parser line parsing."""

import re
from typing import Annotated, Literal, NotRequired, TypedDict

from muninn.schema import SchemaDoc

TcpFlag = Annotated[str, SchemaDoc("TCP flag name, such as `established`.")]


class AddressSpec(TypedDict):
    """Source or destination address in an access list entry."""

    kind: str
    value: NotRequired[str]
    wildcard: NotRequired[str]
    name: NotRequired[Annotated[str, SchemaDoc("Object group name.")]]


class PortSpec(TypedDict):
    """Port comparison with port names or numbers in command order."""

    operator: str
    ports: NotRequired[list[str]]


class TtlSpec(TypedDict):
    """Time-to-live match with an optional comparison operator."""

    operator: NotRequired[str]
    value: int


class TcpFlags(TypedDict):
    """TCP flags matched by the entry."""

    flags: dict[TcpFlag, Literal["include"]]


class TimeRange(TypedDict):
    """Configured time range and its reported status."""

    name: str
    status: NotRequired[str]


class AclParsedFields(TypedDict, total=False):
    """Match criteria and modifiers parsed from an access list entry."""

    protocol: str
    source: AddressSpec
    source_port: PortSpec
    destination: AddressSpec
    destination_port: PortSpec
    log: bool
    ttl: TtlSpec
    tcp_flags: TcpFlags
    extra: Annotated[
        list[str], SchemaDoc("Unrecognized trailing tokens in command order.")
    ]
    log_input: bool
    dscp: str
    precedence: str
    time_range: TimeRange
    icmp_message: str


_PORT_OPERATORS = frozenset({"eq", "neq", "lt", "gt", "range"})
_TCP_FLAGS = frozenset({"established"})
_ICMP_MESSAGES = frozenset(
    {
        "echo",
        "echo-reply",
        "mld-query",
        "packet-too-big",
        "router-advertisement",
        "ttl-exceeded",
        "unreachable",
    }
)


def configured_rule(line: str) -> str:
    """Keep the time range name but leave live status in the parsed fields."""
    return re.sub(r"(\btime-range\s+\S+)\s+\((?:in)?active\)", r"\1", line)


def parse_standard_ace_body(body: str) -> AclParsedFields:
    """Parse the non-sequence portion of a standard ACL ACE."""
    tokens = body.split()
    parsed: AclParsedFields = {}

    source, index = _parse_address(tokens, 0, ip_version=4)
    if source:
        parsed["source"] = source

    _parse_trailing_modifiers(parsed, tokens[index:], protocol=None)
    return parsed


def parse_extended_ace_body(body: str, *, ip_version: Literal[4, 6]) -> AclParsedFields:
    """Parse the non-sequence portion of an extended ACL ACE."""
    tokens = body.split()
    if not tokens:
        return {}

    parsed: AclParsedFields = {"protocol": tokens[0]}
    index = 1

    source, index = _parse_address(tokens, index, ip_version=ip_version)
    if source:
        parsed["source"] = source

    source_port, index = _parse_port_spec(tokens, index)
    if source_port is not None:
        parsed["source_port"] = source_port

    destination, index = _parse_address(tokens, index, ip_version=ip_version)
    if destination:
        parsed["destination"] = destination

    destination_port, index = _parse_port_spec(tokens, index)
    if destination_port is not None:
        parsed["destination_port"] = destination_port

    _parse_trailing_modifiers(parsed, tokens[index:], protocol=tokens[0])
    return parsed


def _parse_address(
    tokens: list[str], index: int, *, ip_version: Literal[4, 6]
) -> tuple[AddressSpec | None, int]:
    """Parse an ACL address specification."""
    if index >= len(tokens):
        return None, index

    token = tokens[index]
    special_address, next_index = _parse_special_address(tokens, index, token)
    if special_address is not None:
        return special_address, next_index

    ipv4_network, next_index = _parse_ipv4_network(tokens, index, token, ip_version)
    if ipv4_network is not None:
        return ipv4_network, next_index

    kind = "prefix" if "/" in token else "address"
    return {"kind": kind, "value": token}, index + 1


def _parse_special_address(
    tokens: list[str], index: int, token: str
) -> tuple[AddressSpec | None, int]:
    """Parse common ACL address keywords like any, host, and object-group."""
    if token == "any":  # nosec B105
        return {"kind": "any"}, index + 1

    if token == "host" and index + 1 < len(tokens):  # nosec B105
        return {"kind": "host", "value": tokens[index + 1]}, index + 2

    if token == "object-group" and index + 1 < len(tokens):  # nosec B105
        return {"kind": "object-group", "name": tokens[index + 1]}, index + 2

    return None, index


def _parse_ipv4_network(
    tokens: list[str],
    index: int,
    token: str,
    ip_version: Literal[4, 6],
) -> tuple[AddressSpec | None, int]:
    """Parse IPv4 network address forms."""
    if ip_version != 4:
        return None, index

    current = token.rstrip(",")
    if index + 1 < len(tokens) and _looks_like_ipv4(tokens[index + 1]):
        return {
            "kind": "network",
            "value": current,
            "wildcard": tokens[index + 1],
        }, index + 2

    if _has_wildcard_bits(tokens, index):
        return {
            "kind": "network",
            "value": current,
            "wildcard": tokens[index + 3],
        }, index + 4

    return None, index


def _has_wildcard_bits(tokens: list[str], index: int) -> bool:
    """Return whether tokens contain an IOS 'wildcard bits' sequence."""
    return (
        index + 3 < len(tokens)
        and tokens[index + 1] == "wildcard"
        and tokens[index + 2] == "bits"
    )


def _parse_port_spec(tokens: list[str], index: int) -> tuple[PortSpec | None, int]:
    """Parse a TCP/UDP port clause if present."""
    if index >= len(tokens):
        return None, index

    operator = tokens[index]
    if operator not in _PORT_OPERATORS:
        return None, index

    if operator == "range" and index + 2 < len(tokens):
        return {
            "operator": operator,
            "ports": [tokens[index + 1], tokens[index + 2]],
        }, index + 3

    if index + 1 < len(tokens):
        return {"operator": operator, "ports": [tokens[index + 1]]}, index + 2

    return {"operator": operator}, index + 1


def _parse_trailing_modifiers(
    parsed: AclParsedFields, tokens: list[str], *, protocol: str | None
) -> None:
    """Parse trailing ACL modifiers such as log, dscp, and ICMP type."""
    extras: list[str] = []
    index = 0

    while index < len(tokens):
        modifier_index = _consume_simple_flag(parsed, tokens, index)
        if modifier_index is not None:
            index = modifier_index
            continue

        modifier_index = _consume_value_modifier(parsed, tokens, index)
        if modifier_index is not None:
            index = modifier_index
            continue

        modifier_index = _consume_time_range(parsed, tokens, index)
        if modifier_index is not None:
            index = modifier_index
            continue

        modifier_index = _consume_protocol_modifier(parsed, tokens, index, protocol)
        if modifier_index is not None:
            index = modifier_index
            continue

        extras.append(tokens[index])
        index += 1

    if extras:
        parsed["extra"] = extras


def _consume_simple_flag(
    parsed: AclParsedFields, tokens: list[str], index: int
) -> int | None:
    """Consume simple boolean trailing modifiers."""
    token = tokens[index]
    if token == "log":  # nosec B105
        parsed["log"] = True
        return index + 1
    if token == "log-input":  # nosec B105
        parsed["log_input"] = True
        return index + 1
    return None


def _consume_value_modifier(
    parsed: AclParsedFields, tokens: list[str], index: int
) -> int | None:
    """Consume key/value modifiers like dscp, precedence, tos, and ttl."""
    token = tokens[index]
    if token in {"dscp", "precedence"} and index + 1 < len(tokens):
        parsed[token] = tokens[index + 1]
        return index + 2

    if token == "ttl" and index + 1 < len(tokens):  # nosec B105
        if index + 2 < len(tokens) and tokens[index + 1] in _PORT_OPERATORS:
            parsed["ttl"] = {
                "operator": tokens[index + 1],
                "value": int(tokens[index + 2]),
            }
            return index + 3

        parsed["ttl"] = {"value": int(tokens[index + 1])}
        return index + 2

    return None


def _consume_time_range(
    parsed: AclParsedFields, tokens: list[str], index: int
) -> int | None:
    """Consume a time-range modifier and optional status."""
    if tokens[index] != "time-range" or index + 1 >= len(tokens):
        return None

    time_range: TimeRange = {"name": tokens[index + 1]}
    next_index = index + 2
    if next_index < len(tokens) and tokens[next_index].startswith("("):
        status, next_index = _consume_parenthesized_status(tokens, next_index)
        time_range["status"] = status

    parsed["time_range"] = time_range
    return next_index


def _consume_protocol_modifier(
    parsed: AclParsedFields,
    tokens: list[str],
    index: int,
    protocol: str | None,
) -> int | None:
    """Consume protocol-specific trailing modifiers."""
    token = tokens[index]
    if protocol == "tcp" and token in _TCP_FLAGS:
        parsed["tcp_flags"] = {"flags": {token: "include"}}
        return index + 1

    if protocol == "icmp" and token in _ICMP_MESSAGES and "icmp_message" not in parsed:
        parsed["icmp_message"] = token
        return index + 1

    return None


def _consume_parenthesized_status(tokens: list[str], index: int) -> tuple[str, int]:
    """Consume one or more tokens that form a parenthesized status string."""
    token = tokens[index]
    if token.endswith(")"):
        return token.strip("()"), index + 1

    parts = [token.lstrip("(")]
    next_index = index + 1
    while next_index < len(tokens):
        part = tokens[next_index]
        parts.append(part.rstrip(")"))
        next_index += 1
        if part.endswith(")"):
            break
    return " ".join(parts), next_index


def _looks_like_ipv4(token: str) -> bool:
    """Return whether a token looks like an IPv4 address or wildcard."""
    parts = token.split(".")
    return len(parts) == 4 and all(part.isdigit() for part in parts)
