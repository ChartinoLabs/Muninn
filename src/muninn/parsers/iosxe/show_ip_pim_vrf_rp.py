"""Parse IOS-XE show ip pim vrf rp."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_pim_vrf_rp import ShowIpPimVrfRpResultWithNulls

GroupAddress = Annotated[str, SchemaDoc("Multicast group address.")]


class GroupMapping(TypedDict):
    """Selected RP for a multicast group."""

    rp: str
    uptime: NotRequired[str]
    expires: NotRequired[str]


class ShowIpPimVrfRpResult(TypedDict):
    """Fields reported by show ip pim vrf rp."""

    groups: dict[GroupAddress, GroupMapping]


@register(OS.CISCO_IOSXE, "show ip pim rp")
@register(OS.CISCO_IOSXE, r"show ip pim vrf (?P<vrf>\S+) rp")
class ShowIpPimVrfRpParser(
    BaseParser[ShowIpPimVrfRpResult, "ShowIpPimVrfRpResultWithNulls"]
):
    """Parse show ip pim vrf rp."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpPimVrfRpResult:
        """Extract structured data from the CLI reply."""
        groups: dict[str, GroupMapping] = {}
        for match in re.finditer(
            r"Group: (\S+?), RP: ([\d.]+)(?:, uptime (\S+), expires (\S+))?", output
        ):
            group, address, uptime, expires = match.groups()
            entry = GroupMapping(rp=address)
            if uptime:
                entry.update(uptime=uptime, expires=expires)
            groups[group] = entry
        if not groups:
            msg = "No multicast group mappings found"
            raise ValueError(msg)
        return {"groups": groups}
