"""Parse NX-OS 'show bgp ipv4 unicast path-attribute unknown' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

from ._tables import lines, present, wrapped

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_bgp_ipv4_unicast_path_attribute_unknown import (
        ShowBgpIpv4UnicastPathAttributeUnknownResultWithNulls,
    )


class ShowBgpIpv4UnicastPathAttributeUnknownResult(TypedDict):
    """Next hops per network with unknown path attributes."""

    networks: dict[Prefix, list[str]]


@register(OS.CISCO_NXOS, "show bgp ipv4 unicast path-attribute unknown")
class ShowBgpIpv4UnicastPathAttributeUnknownParser(
    BaseParser[
        ShowBgpIpv4UnicastPathAttributeUnknownResult,
        "ShowBgpIpv4UnicastPathAttributeUnknownResultWithNulls",
    ]
):
    """Parse show bgp ipv4 unicast path-attribute unknown on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpIpv4UnicastPathAttributeUnknownResult:
        """Parse the CLI output."""
        rows = lines(output)
        header = next(rows, "")
        if header != "Network Next Hop":
            raise ValueError(f"Invalid BGP network heading: {header}")
        networks: dict[str, list[str]] = {}
        pattern = rf"({IPV4_PREFIX}) ({IPV4_ADDRESS}|--?|N/A)"
        for row in wrapped(rows, pattern):
            if re.fullmatch(IPV4_PREFIX, row):
                row += " -"
            if not (match := re.fullmatch(pattern, row)):
                raise ValueError(f"Invalid BGP network: {row}")
            if (
                match[1] in networks
                and not present(match[2])
                and not networks[match[1]]
            ):
                raise ValueError(f"Duplicate network: {row}")
            hops = networks.setdefault(match[1], [])
            if match[2] in hops:
                raise ValueError(f"Duplicate next hop: {row}")
            if present(match[2]):
                hops.append(match[2])
        if not networks:
            raise ValueError("No BGP networks")
        return {"networks": networks}
