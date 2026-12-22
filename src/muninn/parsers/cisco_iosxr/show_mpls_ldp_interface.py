"""Parse IOS-XR show mpls ldp interface."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._ldp import parse_vrf

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mpls_ldp_interface import (
        ShowMplsLdpInterfaceResultWithNulls,
    )


class Interface(TypedDict):
    """LDP interface state."""

    interface_id: str
    vrf_id: str
    enabled: NotRequired[bool]
    enabled_via_config: NotRequired[str]


@register(OS.CISCO_IOSXR, "show mpls ldp interface")
class ShowMplsLdpInterfaceParser(
    BaseParser[
        dict[VrfName, dict[InterfaceName, Interface]],
        "ShowMplsLdpInterfaceResultWithNulls",
    ]
):
    """Parse mpls ldp interface output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> dict[VrfName, dict[InterfaceName, Interface]]:
        """Return structured mpls ldp interface data."""
        result: dict[VrfName, dict[InterfaceName, Interface]] = {}
        pending = None
        entry = None
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("Interface "):
                match = re.fullmatch(r"Interface (\S+) \((0x[\da-fA-F]+)\)", line)
                if pending or not match:
                    raise ValueError("Invalid LDP interface")
                pending = match
                entry = None
            elif line.startswith("VRF:") and pending:
                vrf, identifier = parse_vrf(line)
                interfaces = result.setdefault(vrf, {})
                name = canonical_interface_name(pending[1], os=OS.CISCO_IOSXR)
                if name in interfaces:
                    raise ValueError("Duplicate LDP interface")
                entry = interfaces[name] = Interface(
                    interface_id=pending[2], vrf_id=identifier
                )
                pending = None
            elif entry is not None:
                if line == "Disabled:":
                    entry["enabled"] = False
                elif m := re.fullmatch(r"Enabled via config: (.+)", line):
                    entry.update(enabled=True, enabled_via_config=m[1])
        if not result or pending:
            raise ValueError("Missing LDP interface or VRF")
        return result
