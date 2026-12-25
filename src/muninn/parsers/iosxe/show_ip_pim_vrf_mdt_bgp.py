"""Parse IOS-XE show ip pim vrf <vrf> mdt bgp."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks
from muninn.parsers.iosxe._multicast import content_lines, unset
from muninn.patterns import IPV4_ADDRESS, IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import GroupAddress, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_pim_vrf_mdt_bgp import (
        ShowIpPimVrfMdtBgpResultWithNulls,
    )

RouterId = Annotated[str, SchemaDoc("BGP router ID.")]


class Router(TypedDict, total=False):
    """Next hop advertised by an MDT router."""

    next_hop: str


class ShowIpPimVrfMdtBgpResult(TypedDict):
    """Next hops by default MDT group and BGP router ID."""

    mdt_default_groups: dict[GroupAddress, dict[RouterId, Router]]


@register(
    OS.CISCO_IOSXE,
    r"show ip pim vrf (?P<vrf>[^\s|]+) mdt bgp",
    doc_template="show ip pim vrf <vrf> mdt bgp",
)
class ShowIpPimVrfMdtBgpParser(
    BaseParser[ShowIpPimVrfMdtBgpResult, "ShowIpPimVrfMdtBgpResultWithNulls"]
):
    """Parse show ip pim vrf <vrf> mdt bgp."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.BGP}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpPimVrfMdtBgpResult:
        """Associate each router ID and next hop with its MDT group."""
        groups: dict[str, dict[str, Router]] = {}
        for header, rows in blocks(
            content_lines(output), rf"MDT-default group ({IPV4_ADDRESS})"
        ):
            if not rows:
                raise ValueError(f"Missing MDT next hop: {header[0]}")
            for line in rows:
                match = re.fullmatch(rf"rid:({IPV4_ADDRESS})\s+next_hop:(.*)", line)
                if not match:
                    raise ValueError(f"Invalid MDT BGP row: {line}")
                router = Router()
                if not unset(match[2]):
                    if not IPV4_ADDRESS_RE.fullmatch(match[2]):
                        raise ValueError(f"Invalid MDT next hop: {line}")
                    router["next_hop"] = match[2]
                add(groups.setdefault(header[1], {}), match[1], router, line)
        if not groups:
            raise ValueError("No default MDT groups")
        return {"mdt_default_groups": groups}
