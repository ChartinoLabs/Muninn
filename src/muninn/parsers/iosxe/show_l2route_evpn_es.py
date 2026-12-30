"""Parse IOS-XE 'show l2route evpn es' output."""

import re
from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import Esi, add, present
from muninn.parsers.iosxe._l2route import (
    ESI,
    ORIGIN_RTR,
    PRODUCER,
    Producer,
    RouterIp,
    hop_and_number,
    next_hop,
    table,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2route_evpn_es import (
        ShowL2routeEvpnEsResultWithNulls,
    )


class SegmentRoute(TypedDict):
    """Next hop and NFN bitmap for an Ethernet segment route."""

    next_hops: NotRequired[list[str]]
    nfn_bitmap: NotRequired[int]


class ShowL2routeEvpnEsResult(TypedDict):
    """Ethernet segment routes by ESI, origin router, and producer."""

    ethernet_segments: dict[Esi, dict[RouterIp, dict[Producer, SegmentRoute]]]


_HEADER = "ESI Orig Router IP Prod Next Hop(s) NFN Bitmap"


def _segment(line: str) -> tuple[str, str, str, SegmentRoute]:
    try:
        esi, router, producer, *tail = line.split(maxsplit=3)
        if not re.fullmatch(r"[\da-fA-F]{4}(?:\.[\da-fA-F]{4}){4}", esi):
            raise ValueError
        if not present(producer):
            raise ValueError
        ip_address(router)
        hop, bitmap = hop_and_number(tail[0] if tail else "")
        entry = SegmentRoute()
        if present(hop):
            entry["next_hops"] = [next_hop(hop)]
        if present(bitmap):
            entry["nfn_bitmap"] = int(bitmap)
    except ValueError as exc:
        raise ValueError(f"Invalid Ethernet segment route: {line}") from exc
    return esi, router, producer, entry


@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn es {ESI}",
    doc_template="show l2route evpn es esi <esi>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn es {PRODUCER}",
    doc_template="show l2route evpn es producer <producer>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show l2route evpn es(?: {PRODUCER})? {ORIGIN_RTR}(?: {ESI})?",
    doc_template=(
        "show l2route evpn es [producer <producer>] origin-rtr <origin-rtr> [esi <esi>]"
    ),
)
@register(OS.CISCO_IOSXE, "show l2route evpn es")
class ShowL2routeEvpnEsParser(
    BaseParser[ShowL2routeEvpnEsResult, "ShowL2routeEvpnEsResultWithNulls"]
):
    """Parse Ethernet segment routes by ESI, origin router, and producer."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2routeEvpnEsResult:
        """Read the route table."""
        result = ShowL2routeEvpnEsResult(ethernet_segments={})
        for line, _ in table(output, _HEADER, cls.command):
            esi, router, producer, entry = _segment(line)
            producers = (
                result["ethernet_segments"].setdefault(esi, {}).setdefault(router, {})
            )
            add(producers, producer, entry, line)
        return result
