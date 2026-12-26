"""Parse IPv6 router advertisements on NX-OS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress, Prefix
from muninn.tags import ParserTag

from ._routing import MISSING, fields, insert, interface_name, present, row_fields
from ._tables import NUMBER, blocks, lines, number_or_word

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ipv6_routers import ShowIpv6RoutersResultWithNulls


class PrefixInfo(TypedDict, total=False):
    """Advertised prefix flags and lifetimes."""

    onlink_flag: int
    autonomous_flag: int
    valid_lifetime: int | str
    preferred_lifetime: int | str


class Router(TypedDict, total=False):
    """Advertisement settings and prefixes for one router on one link."""

    last_update_minutes: float | str
    current_hop_limit: int
    lifetime: int | str
    addr_flag: int
    other_flag: int
    mtu: int
    home_agent_flag: int
    preference: str
    reachable_time_ms: int
    retransmission_time_ms: int
    prefixes: dict[Prefix, PrefixInfo]


class ShowIpv6RoutersResult(TypedDict):
    """Link-local router addresses scoped to the receiving interface."""

    interfaces: dict[InterfaceName, dict[NeighborAddress, Router]]


_ROUTER = (
    rf"Router ([\da-fA-F]*:[\da-fA-F:]+) on ({INTERFACE_NAME}) *, "
    rf"last update time ({MISSING}|\S+) min"
)
_SETTINGS = (
    rf"Current_hop_limit (?P<current_hop_limit>{NUMBER}), "
    rf"Lifetime (?P<lifetime>{MISSING}|\S+), AddrFlag (?P<addr_flag>{NUMBER}), "
    rf"OtherFlag (?P<other_flag>{NUMBER}), MTU (?P<mtu>{NUMBER})",
    rf"HomeAgentFlag (?P<home_agent_flag>{NUMBER}), Preference (?P<preference>.+)",
    rf"Reachable time (?P<reachable_time_ms>{NUMBER}) msec, "
    rf"Retransmission time (?P<retransmission_time_ms>{NUMBER}) msec",
)
_PREFIX = (
    rf"Prefix ([\da-fA-F:]+/\d+) onlink_flag (?P<onlink_flag>{NUMBER}) "
    rf"autonomous_flag (?P<autonomous_flag>{NUMBER})"
)
_LIFETIMES = (
    rf"valid lifetime (?P<valid_lifetime>{MISSING}|\S+), "
    rf"preferred lifetime (?P<preferred_lifetime>{MISSING}|\S+)",
)


def _router(age: str, rows: list[str]) -> Router:
    start = next(
        (i for i, row in enumerate(rows) if row.startswith("Prefix ")), len(rows)
    )
    data = fields(
        rows[:start],
        _SETTINGS,
        current_hop_limit=int,
        lifetime=number_or_word,
        addr_flag=int,
        other_flag=int,
        mtu=int,
        home_agent_flag=int,
        reachable_time_ms=int,
        retransmission_time_ms=int,
    )
    if present(age):
        data["last_update_minutes"] = (
            float(age) if age.replace(".", "", 1).isdigit() else age
        )
    result = cast(Router, data)
    if start < len(rows):
        prefixes: dict[str, PrefixInfo] = {}
        for header, body in blocks(rows[start:], _PREFIX):
            prefix = row_fields(header, onlink_flag=int, autonomous_flag=int)
            prefix.update(
                fields(
                    body,
                    _LIFETIMES,
                    valid_lifetime=number_or_word,
                    preferred_lifetime=number_or_word,
                )
            )
            insert(prefixes, header[1], cast(PrefixInfo, prefix), header[0])
        result["prefixes"] = prefixes
    return result


@register(
    OS.CISCO_NXOS,
    r"show ipv6 routers(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show ipv6 routers [vrf <vrf>]",
)
class ShowIpv6RoutersParser(
    BaseParser[ShowIpv6RoutersResult, "ShowIpv6RoutersResultWithNulls"]
):
    """Parse 'show ipv6 routers' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpv6RoutersResult:
        """Group routers by interface without guessing the VRF."""
        interfaces: dict[str, dict[str, Router]] = {}
        for header, rows in blocks(lines(output), _ROUTER):
            routers = interfaces.setdefault(interface_name(header[2]), {})
            insert(routers, header[1], _router(header[3], rows), header[0])
        return {"interfaces": interfaces}
