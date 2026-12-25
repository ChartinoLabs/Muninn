"""Parse IOS-XE IPv6 MLD snooping multicast router ports."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import absent, interface, rows
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_mld_snooping_mrouter import (
        ShowIpv6MldSnoopingMrouterResultWithNulls,
    )


class ShowIpv6MldSnoopingMrouterResult(TypedDict):
    """Multicast router ports by VLAN."""

    vlans: dict[VlanId, list[str]]


@register(OS.CISCO_IOSXE, "show ipv6 mld snooping mrouter")
class ShowIpv6MldSnoopingMrouterParser(
    BaseParser[
        ShowIpv6MldSnoopingMrouterResult, "ShowIpv6MldSnoopingMrouterResultWithNulls"
    ]
):
    """Parse show ipv6 mld snooping mrouter."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MldSnoopingMrouterResult:
        """Retain the Router label in the ports column."""
        vlans: dict[str, list[str]] = {}
        for line in rows(output, "Vlan ports"):
            match = re.fullmatch(r"(\d+)(?: (.+))?", line)
            if not match:
                raise ValueError(f"Invalid multicast router row: {line}")
            if absent(match[2] or ""):
                if match[1] in vlans:
                    raise ValueError(f"Duplicate multicast router row: {line}")
                vlans[match[1]] = []
                continue
            ports = vlans.setdefault(match[1], [])
            port = match[2] if match[2] == "Router" else interface(match[2], line)
            if port in ports:
                raise ValueError(f"Duplicate multicast router port: {line}")
            ports.append(port)
        return {"vlans": vlans}
