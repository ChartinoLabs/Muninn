"""IOS XR LDP interface status."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mpls_ldp_interface_brief import (
        ShowMplsLdpInterfaceBriefResultWithNulls,
    )


class LdpInterface(TypedDict):
    """Configuration and operational state."""

    vrf: str
    configured: bool
    enabled: bool
    igp_auto_config: bool


@register(OS.CISCO_IOSXR, "show mpls ldp interface brief")
class ShowMplsLdpInterfaceBriefParser(
    BaseParser[
        dict[InterfaceName, LdpInterface], "ShowMplsLdpInterfaceBriefResultWithNulls"
    ]
):
    """Parse the LDP interface inventory."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> dict[InterfaceName, LdpInterface]:
        """Key by interface, which belongs to a single VRF."""
        result: dict[InterfaceName, LdpInterface] = {}
        for line in output.splitlines():
            if m := re.fullmatch(
                r"(\S+)\s+(\S+)\s+([YN])\s+([YN])\s+(\d+)\s+.+", line.strip()
            ):
                result[canonical_interface_name(m[1], os=OS.CISCO_IOSXR)] = {
                    "vrf": m[2],
                    "configured": m[3] == "Y",
                    "enabled": m[4] == "Y",
                    "igp_auto_config": int(m[5]) > 0,
                }
        if not result:
            raise ValueError("No LDP interfaces")
        return result
