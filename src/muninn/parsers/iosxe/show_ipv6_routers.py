"""Parse IOS-XE 'show ipv6 routers' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_routing import settings
from muninn.parsers.iosxe._routing import (
    NUMBER,
    VRF_ARGUMENT,
    add,
    interface,
    lines,
    present,
)
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress, Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_routers import ShowIpv6RoutersResultWithNulls


class PrefixInfo(TypedDict):
    """Advertised prefix flags and lifetimes."""

    flags: NotRequired[list[str]]
    valid_lifetime: NotRequired[str | int]
    preferred_lifetime: NotRequired[str | int]


class Router(TypedDict):
    """Router advertisement parameters for one interface."""

    last_update_minutes: NotRequired[str | int]
    status: NotRequired[str]
    hops: NotRequired[int]
    lifetime_seconds: NotRequired[int]
    addr_flag: NotRequired[int]
    other_flag: NotRequired[int]
    mtu: NotRequired[int]
    home_agent_flag: NotRequired[int]
    preference: NotRequired[str]
    reachable_time: NotRequired[int]
    reachable_time_description: NotRequired[str]
    retransmit_time: NotRequired[int]
    retransmit_time_description: NotRequired[str]
    prefixes: NotRequired[dict[Prefix, PrefixInfo]]


class ShowIpv6RoutersResult(TypedDict):
    """IPv6 routers scoped to the receiving interface."""

    interfaces: dict[InterfaceName, dict[NeighborAddress, Router]]


_ROUTER = re.compile(
    rf"Router ([\da-fA-F:]+) on ({INTERFACE_NAME}), last update (\S+) min(?:, (.+))?"
)
_ATTRIBUTES = (
    re.compile(
        rf"Hops (?P<hops>{NUMBER}), Lifetime (?P<lifetime_seconds>{NUMBER}) sec,"
        rf" AddrFlag=(?P<addr_flag>{NUMBER}), OtherFlag=(?P<other_flag>{NUMBER}),"
        rf" MTU=(?P<mtu>{NUMBER})"
    ),
    re.compile(
        rf"HomeAgentFlag=(?P<home_agent_flag>{NUMBER}), Preference=(?P<preference>.+)"
    ),
    re.compile(
        rf"Reachable time (?P<reachable_time>{NUMBER})"
        r" \((?P<reachable_time_description>[^)]+)\),"
        rf" Retransmit time (?P<retransmit_time>{NUMBER})"
        r" \((?P<retransmit_time_description>[^)]+)\)"
    ),
)


def _router(match: re.Match[str]) -> Router:
    router = Router()
    age, status = match[3], match[4]
    if present(age):
        router["last_update_minutes"] = int(age) if age.isdecimal() else age
    if status and present(status):
        router["status"] = status
    return router


def _attributes(router: Router, line: str) -> None:
    text = ("preference", "reachable_time_description", "retransmit_time_description")
    fields = cast(Router, settings(line, _ATTRIBUTES, text=text))
    if fields.keys() & router.keys():
        raise ValueError(f"Duplicate router attribute: {line}")
    router.update(fields)


def _lifetimes(prefix: PrefixInfo, line: str) -> None:
    match = re.fullmatch(r"Valid lifetime (\S+), preferred lifetime (\S+)", line)
    if not match:
        raise ValueError(f"Invalid prefix lifetimes: {line}")
    valid, preferred = match.groups()
    if present(valid):
        prefix["valid_lifetime"] = int(valid) if valid.isdecimal() else valid
    if present(preferred):
        prefix["preferred_lifetime"] = (
            int(preferred) if preferred.isdecimal() else preferred
        )


@register(
    OS.CISCO_IOSXE,
    rf"show ipv6 routers vrf (?P<vrf>{VRF_ARGUMENT})",
    doc_template="show ipv6 routers vrf <vrf>",
)
@register(OS.CISCO_IOSXE, "show ipv6 routers")
class ShowIpv6RoutersParser(
    BaseParser[ShowIpv6RoutersResult, "ShowIpv6RoutersResultWithNulls"]
):
    """Parse 'show ipv6 routers' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6RoutersResult:
        """Read each advertisement and its optional prefix blocks."""
        interfaces: dict[str, dict[str, Router]] = {}
        router = prefix = None
        for line in lines(output):
            if match := _ROUTER.fullmatch(line):
                router = _router(match)
                add(
                    interfaces.setdefault(interface(match[2]), {}),
                    match[1],
                    router,
                    line,
                )
                prefix = None
            elif router is None:
                raise ValueError(f"Missing router: {line}")
            elif match := re.fullmatch(r"Prefix ([\da-fA-F:]+/\d+)(?: (.+))?", line):
                prefix = PrefixInfo()
                if match[2] and present(match[2]):
                    prefix["flags"] = match[2].split()
                add(router.setdefault("prefixes", {}), match[1], prefix, line)
            elif prefix is not None:
                _lifetimes(prefix, line)
                prefix = None
            else:
                _attributes(router, line)
        if not interfaces:
            raise ValueError("No IPv6 routers")
        return {"interfaces": interfaces}
