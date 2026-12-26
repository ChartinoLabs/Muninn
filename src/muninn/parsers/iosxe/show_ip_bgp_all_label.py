"""Parse IOS-XE show ip bgp all label output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines
from ._security import IP_ADDRESS, PLACEHOLDER, has_value
from .show_bgp_all import RouteDistinguisher
from .show_ip_bgp_labels import PrefixEntry, _build_label_entry

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_bgp_all_label import (
        ShowIpBgpAllLabelResultWithNulls,
    )


class LabelTable(TypedDict):
    """Label bindings for a route distinguisher."""

    vrf: NotRequired[str]
    prefixes: dict[Prefix, PrefixEntry]


class ShowIpBgpAllLabelResult(TypedDict):
    """BGP labels by route distinguisher, network, and next hop."""

    route_distinguishers: dict[RouteDistinguisher, LabelTable]


_PREFIX = rf"{IP_ADDRESS}(?:/\d+)?"
_ROW = re.compile(
    rf"(?:({_PREFIX})\s+)?({IP_ADDRESS})\s+"
    rf"({PLACEHOLDER}|[^/\s]+)/({PLACEHOLDER}|[^/\s]+)"
)


def _labels(rows: list[str], table: LabelTable) -> None:
    network = pending = None
    for line in rows:
        if re.fullmatch(_PREFIX, line) and not pending:
            network = pending = line
            continue
        row = _ROW.fullmatch(line)
        if not row or (pending and row[1]):
            raise ValueError(f"Invalid BGP label row: {line}")
        network = row[1] or network
        if not network:
            raise ValueError(f"Missing BGP network: {line}")
        pending = None
        prefix = table["prefixes"].setdefault(network, PrefixEntry(next_hops={}))
        entry = _build_label_entry(
            row[3] if has_value(row[3]) else "nolabel",
            row[4] if has_value(row[4]) else "nolabel",
        )
        add(prefix["next_hops"], row[2], entry, line)
    if pending:
        raise ValueError(f"Missing next hop for network: {pending}")


@register(
    OS.CISCO_IOSXE,
    r"show ip bgp (?P<address_family>[\w-]+) all label",
    doc_template="show ip bgp <address-family> all label",
)
class ShowIpBgpAllLabelParser(
    BaseParser[ShowIpBgpAllLabelResult, "ShowIpBgpAllLabelResultWithNulls"]
):
    """Parse BGP label pairs in each route distinguisher section."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowIpBgpAllLabelResult:
        """Parse show ip bgp all label output."""
        lines = cli_lines(output)
        if (
            not lines
            or " ".join(lines[0].split()) != "Network Next Hop In label/Out label"
        ):
            raise ValueError("Missing BGP label header")
        result = ShowIpBgpAllLabelResult(route_distinguishers={})
        for header, rows in blocks(
            lines[1:], r"Route Distinguisher: (\S+)(?: \((\S+)\))?"
        ):
            table = LabelTable(prefixes={})
            if header[2]:
                table["vrf"] = header[2]
            add(result["route_distinguishers"], header[1], table, header[0])
            _labels(rows, table)
            if not rows:
                raise ValueError(f"Missing label rows: {header[0]}")
        if not result["route_distinguishers"]:
            raise ValueError("Missing label tables")
        return result
