"""Parse Aruba AOS-CX 'show vrf' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.aruba_aoscx._aoscx_fields import blocks, insert, interface, lines
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_aoscx.show_vrf import ShowVrfResultWithNulls


class VrfInterface(TypedDict):
    """Status of an interface in a VRF."""

    status: NotRequired[str]


class Vrf(TypedDict):
    """Configured interfaces, including explicitly empty tables."""

    interfaces: dict[InterfaceName, VrfInterface]


class ShowVrfResult(TypedDict):
    """VRF configuration and interface status."""

    vrfs: dict[VrfName, Vrf]


_VRF = re.compile(r"VRF Name\s*:\s*(\S+)")
_PORT = re.compile(r"(\d+/\d+/\d+|[a-zA-Z]+\d+|mgmt)(?:\s+(\S+))?")


def _vrf(rows: list[str]) -> Vrf:
    if not rows or rows[0].split() != ["Interfaces", "Status"]:
        raise ValueError(f"Expected interface table: {rows[:1]}")
    vrf = Vrf(interfaces={})
    for row in rows[1:]:
        match = _PORT.fullmatch(row)
        if not match:
            raise ValueError(f"Invalid VRF interface: {row}")
        entry = VrfInterface()
        if populated(match[2]):
            entry["status"] = match[2]
        insert(vrf["interfaces"], interface(match[1]), entry, row)
    return vrf


@register(OS.ARUBA_AOSCX, "show vrf")
class ShowVrfParser(BaseParser[ShowVrfResult, "ShowVrfResultWithNulls"]):
    """Parse 'show vrf'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VRF, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowVrfResult:
        """Read configured VRFs and the status of their interfaces."""
        rows = lines(output, cls.command)
        if rows[0] != "VRF Configuration:":
            raise ValueError(f"Expected VRF configuration: {rows[0]}")
        result = ShowVrfResult(vrfs={})
        for match, group in blocks(rows[1:], _VRF):
            insert(result["vrfs"], match[1], _vrf(group), match[0])
        return result
