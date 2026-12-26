"""Parser for 'show route' command on Cisco ASA and FTD.

Parses the routing table from Cisco ASA and Firepower Threat Defense CLI output.
Handles BGP, connected, local, and static routes including ECMP
(Equal-Cost Multi-Path) entries with multiple next-hops per prefix.
Also handles line-wrapped entries where long interface names cause
the "is directly connected" portion to wrap to the next line.
"""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_ftd.show_route import (
        ShowAsaRouteResultWithNulls,
        ShowRouteResultWithNulls,
    )


class NextHopEntry(TypedDict):
    """Schema for a single next-hop entry within a route."""

    next_hop: str
    interface: NotRequired[str]
    admin_distance: NotRequired[int]
    metric: NotRequired[int]
    uptime: NotRequired[str]


class RouteEntry(TypedDict):
    """Schema for a single route entry in the routing table."""

    code: str
    next_hops: list[NextHopEntry]


class ShowRouteResult(TypedDict):
    """Schema for 'show route' parsed output on Cisco FTD."""

    gateway_of_last_resort: NotRequired[str | None]
    routes: dict[Prefix, RouteEntry]


class AsaNextHop(NextHopEntry):
    """A later path can have a different code for the same prefix."""

    code: NotRequired[str]
    tunneled: NotRequired[bool]


class AsaRoute(TypedDict):
    """Route with the original dotted mask."""

    code: str
    subnet_mask: str
    next_hops: list[AsaNextHop]


Destination = Annotated[
    str, SchemaDoc("Destination address or name with prefix length or dotted mask.")
]


class ShowAsaRouteResult(TypedDict):
    """ASA routes including the gateway network."""

    gateway_of_last_resort: NotRequired[str]
    gateway_network: NotRequired[str]
    routes: dict[Destination, AsaRoute]


_ROUTE = re.compile(rf"(?!\[)(\S+(?:\s+\S+)?)\s+(\S+)\s+({IPV4_ADDRESS})(?:\s+(.+))?")
_HOP = re.compile(
    rf"(?:\[(?P<distance>{NUMBER})(?:/(?P<metric>{NUMBER}))?\]\s+)?"
    rf"(?:via\s+(?P<ip>{IPV4_ADDRESS})|(?:is )?(?P<kind>directly "
    r"connected|connected by VPN \(advertised\)))"
    r"(?:,\s*(?P<first>[^,\s]+)(?:,\s*(?P<interface>\S+))?)?(?P<tunneled> tunneled)?"
)
_AGE = re.compile(r"\d+:\d+:\d+|(?:\d+[a-z])+|never")


def _hop(text: str) -> AsaNextHop:
    m = _HOP.fullmatch(text)
    if not m or (m["kind"] and not m["first"]):
        raise ValueError(f"Invalid next hop: {text}")
    hop = AsaNextHop(next_hop=m["ip"] or m["kind"])
    if m["distance"] and not is_unset(m["distance"]):
        hop["admin_distance"] = int(m["distance"])
    if m["metric"] and not is_unset(m["metric"]):
        hop["metric"] = int(m["metric"])
    if m["first"] and not is_unset(m["first"]):
        if m["interface"] or (m["ip"] and _AGE.fullmatch(m["first"])):
            hop["uptime"] = m["first"]
        else:
            hop["interface"] = canonical_interface_name(m["first"], os=OS.CISCO_ASA)
    if m["interface"] and not is_unset(m["interface"]):
        hop["interface"] = canonical_interface_name(m["interface"], os=OS.CISCO_ASA)
    if m["tunneled"]:
        hop["tunneled"] = True
    return hop


def _mask_to_prefix_length(mask: str) -> int:
    """Convert a dotted-decimal subnet mask to a CIDR prefix length.

    Args:
        mask: Dotted-decimal mask string (e.g., "255.255.255.0").

    Returns:
        Integer prefix length (e.g., 24).
    """
    octets = mask.split(".")
    binary = "".join(f"{int(octet):08b}" for octet in octets)
    return binary.count("1")


# --- Regex patterns ---

# Gateway of last resort line
_GATEWAY_RE = re.compile(r"^Gateway of last resort is (\S+) to network (\S+)\s*$")
_GATEWAY_NOT_SET_RE = re.compile(r"^Gateway of last resort is not set\s*$")

# Route entry line:
# Examples:
#   B*       0.0.0.0 0.0.0.0 [20/0] via 172.16.2.135, 20:41:24
#   C        192.168.1.0 255.255.255.0 is directly connected, HA
#   L        192.168.1.1 255.255.255.255 is directly connected, HA
#   S        172.16.9.0 255.255.192.0 [1/0] is directly connected, Null0
_ROUTE_RE = re.compile(
    r"^([A-Z])(\*)?\s+"
    rf"({IPV4_ADDRESS})\s+"
    rf"({IPV4_ADDRESS})\s*"
    r"(.*)$"
)

# Continuation next-hop line (indented, starts with [AD/metric])
# Example: [20/0] via 172.16.2.134, 20:41:24
_CONTINUATION_RE = re.compile(
    r"^\s+\[(\d+)/(\d+)\]\s+via\s+"
    rf"({IPV4_ADDRESS})"
    r"(?:,\s*(\S+))?\s*$"
)

# Next-hop with [AD/metric] via IP on a route line
_VIA_NEXTHOP_RE = re.compile(
    r"\[(\d+)/(\d+)\]\s+via\s+"
    rf"({IPV4_ADDRESS})"
    r"(?:,\s*(\S+))?"
    r"\s*$"
)

# Directly connected route (with optional AD/metric prefix for static routes)
_DIRECTLY_CONNECTED_RE = re.compile(
    r"(?:\[(\d+)/(\d+)\]\s+)?is directly connected,\s*(\S+)\s*$"
)

# Wrapped continuation: indented "is directly connected, INTERFACE"
_WRAPPED_CONNECTED_RE = re.compile(r"^\s+is directly connected,\s*(\S+)\s*$")

# Codes legend detection
_CODES_RE = re.compile(r"^Codes:\s")


def _parse_route_nexthop(rest: str) -> NextHopEntry | None:
    """Parse the next-hop portion of a route entry line.

    Handles both "via" next-hops and "is directly connected" entries.
    """
    # Try "is directly connected" first
    m = _DIRECTLY_CONNECTED_RE.search(rest)
    if m:
        hop: NextHopEntry = {
            "next_hop": "directly connected",
            "interface": m.group(3),
        }
        if m.group(1) is not None:
            hop["admin_distance"] = int(m.group(1))
            hop["metric"] = int(m.group(2))
        return hop

    # Try [AD/metric] via next-hop
    m = _VIA_NEXTHOP_RE.search(rest)
    if m:
        hop: NextHopEntry = {
            "next_hop": m.group(3),
            "admin_distance": int(m.group(1)),
            "metric": int(m.group(2)),
        }
        if m.group(4):
            hop["uptime"] = m.group(4)
        return hop

    return None


def _parse_continuation_line(line: str) -> NextHopEntry | None:
    """Parse an indented ECMP continuation line."""
    m = _CONTINUATION_RE.match(line)
    if not m:
        return None
    hop: NextHopEntry = {
        "next_hop": m.group(3),
        "admin_distance": int(m.group(1)),
        "metric": int(m.group(2)),
    }
    if m.group(4):
        hop["uptime"] = m.group(4)
    return hop


def _is_codes_section_line(line: str, in_codes: bool) -> bool:
    """Determine if a line is part of the Codes legend section."""
    stripped = line.strip()
    if _CODES_RE.match(stripped):
        return True
    if in_codes and stripped and not _GATEWAY_RE.match(stripped):
        # Legend continuation lines are indented or contain " - "
        if line.startswith(" ") and " - " in stripped:
            return True
        # Lines that start with code definitions
        if stripped[0:2] in (
            "D ",
            "N1",
            "E1",
            "E2",
            "i ",
            "ia",
            "o ",
            "su",
            "SI",
            "BI",
        ):
            return True
    return False


class _ParseState:
    """Mutable state for the route parsing loop."""

    __slots__ = ("routes", "current_prefix", "pending_route")

    def __init__(self) -> None:
        self.routes: dict[str, RouteEntry] = {}
        self.current_prefix: str | None = None
        self.pending_route: tuple[str, str] | None = None


def _handle_wrapped_line(line: str, state: _ParseState) -> bool:
    """Handle a wrapped 'is directly connected' continuation line.

    Returns True if the line was consumed.
    """
    m_wrapped = _WRAPPED_CONNECTED_RE.match(line)
    if not m_wrapped or state.pending_route is None:
        return False

    prefix_key, code = state.pending_route
    hop: NextHopEntry = {
        "next_hop": "directly connected",
        "interface": m_wrapped.group(1),
    }
    if prefix_key in state.routes:
        state.routes[prefix_key]["next_hops"].append(hop)
    else:
        state.routes[prefix_key] = {"code": code, "next_hops": [hop]}
    state.current_prefix = prefix_key
    state.pending_route = None
    return True


def _handle_continuation(line: str, stripped: str, state: _ParseState) -> bool:
    """Handle an ECMP continuation line (indented next-hop).

    Returns True if the line was consumed.
    """
    if not line.startswith(" ") or _ROUTE_RE.match(stripped):
        return False
    hop_entry = _parse_continuation_line(line)
    if hop_entry and state.current_prefix and state.current_prefix in state.routes:
        state.routes[state.current_prefix]["next_hops"].append(hop_entry)
    return True


def _handle_route_entry(stripped: str, state: _ParseState) -> bool:
    """Handle a primary route entry line.

    Returns True if the line was consumed.
    """
    m_route = _ROUTE_RE.match(stripped)
    if not m_route:
        return False

    state.pending_route = None
    code = m_route.group(1)
    if m_route.group(2):
        code = code + "*"
    network = m_route.group(3)
    mask = m_route.group(4)
    rest = m_route.group(5)

    prefix_len = _mask_to_prefix_length(mask)
    prefix_key = f"{network}/{prefix_len}"

    nexthop = _parse_route_nexthop(rest)
    if nexthop:
        if prefix_key in state.routes:
            state.routes[prefix_key]["next_hops"].append(nexthop)
        else:
            state.routes[prefix_key] = {"code": code, "next_hops": [nexthop]}
        state.current_prefix = prefix_key
    else:
        state.pending_route = (prefix_key, code)
        state.current_prefix = prefix_key

    return True


def _route_rows(output: str, result: dict, *, asa: bool) -> list[str]:
    """Separate the gateway and code legend from the routing table."""
    rows = []
    in_codes = False
    gateway_seen = False
    for line in cli_lines(output) if asa else output.splitlines():
        stripped = line.strip()
        if not stripped:
            in_codes = False
            continue
        if _legend(line, in_codes, asa=asa):
            in_codes = True
            continue
        if not line.startswith(" "):
            in_codes = False
        if stripped.startswith("Gateway of last resort"):
            if asa and gateway_seen:
                raise ValueError(f"Repeated gateway: {line}")
            gateway_seen = True
            _gateway(result, stripped, asa=asa)
        else:
            rows.append(line)
    return rows


def _legend(line: str, in_codes: bool, *, asa: bool) -> bool:
    if not asa:
        return _is_codes_section_line(line, in_codes)
    return bool(
        (in_codes or line.startswith("Codes: "))
        and re.fullmatch(r"(?:Codes: )?[\w*+]+ - [^,]+(?:, [\w*+]+ - [^,]+)*", line)
    )


def _gateway(result: dict, line: str, *, asa: bool) -> None:
    if m := _GATEWAY_RE.fullmatch(line):
        result["gateway_of_last_resort"] = m[1]
        if asa:
            result["gateway_network"] = m[2]
    elif _GATEWAY_NOT_SET_RE.fullmatch(line):
        if not asa:
            result["gateway_of_last_resort"] = None
    elif asa:
        raise ValueError(f"Invalid gateway: {line}")


def _route(routes: dict, m: re.Match[str]) -> dict:
    code, network, mask, _ = m.groups()
    bits = "".join(f"{int(octet):08b}" for octet in mask.split("."))
    # A noncontiguous mask cannot be represented by a prefix length.
    suffix = mask if "01" in bits else str(bits.count("1"))
    prefix = f"{network}/{suffix}"
    route = routes.setdefault(prefix, {"code": code, "next_hops": []})
    route["subnet_mask"] = mask
    return route


def _ftd_row(line: str, state: _ParseState) -> None:
    """Preserve the released FTD handling of incomplete or unsupported rows."""
    if _handle_wrapped_line(line, state):
        return
    if not _handle_continuation(line, line.strip(), state):
        _handle_route_entry(line.strip(), state)


def _read_routes(output: str, os: OS) -> dict:
    """Keep paths in order, including continuations and wrapped entries."""
    state = _ParseState()
    result: dict = {"routes": state.routes}
    rows = iter(_route_rows(output, result, asa=os is OS.CISCO_ASA))
    route = None
    code = ""
    for line in rows:
        if os is OS.CISCO_FTD:
            _ftd_row(line, state)
            continue
        if m := _ROUTE.fullmatch(line):
            route = _route(result["routes"], m)
            code = m[1]
            text = m[4] or next(rows, "")
        else:
            text = line
        if not route or not text:
            raise ValueError(f"Incomplete route: {line}")
        try:
            hop = _hop(text)
        except ValueError as exc:
            raise ValueError(f"Invalid route: {line} ({text})") from exc
        if code != route["code"]:
            hop["code"] = code
        route["next_hops"].append(hop)
    if not result["routes"]:
        raise ValueError("No routes found")
    return result


@register(OS.CISCO_FTD, "show route")
class ShowRouteParser(BaseParser[ShowRouteResult, "ShowRouteResultWithNulls"]):
    """FTD routing table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowRouteResult:
        """Keep the FTD gateway and route schema."""
        return cast(ShowRouteResult, _read_routes(output, cls.os))


@register(OS.CISCO_ASA, "show route")
class ShowAsaRouteParser(BaseParser[ShowAsaRouteResult, "ShowAsaRouteResultWithNulls"]):
    """ASA routing table with the original masks and gateway network."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowAsaRouteResult:
        """Include the printed masks and default network on ASA."""
        return cast(ShowAsaRouteResult, _read_routes(output, cls.os))
