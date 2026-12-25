"""Parse 'show nve vni' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag

from ._fabric import interface, reported, table_rows
from ._nve import Vni, VniEntry, add_vni

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_nve_vni import ShowNveVniResultWithNulls


class ShowNveVniResult(TypedDict):
    """VNIs by interface and VNI, scoped by VRF when shown."""

    vnis: NotRequired[dict[InterfaceName, dict[Vni, VniEntry]]]
    vrfs: NotRequired[dict[VrfName, dict[InterfaceName, dict[Vni, VniEntry]]]]


_HEADER = "Interface VNI Multicast-group State Mode Type [BD/VRF] Flags"
_ROW = re.compile(
    rf"\s*({INTERFACE_NAME})\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+"
    r"(\S+\s+\[[^\]]+\]|\S+)\s*(.+)?"
)


@register(
    OS.CISCO_NXOS, r"show nve vni (?P<vni>\d+)", doc_template="show nve vni <vni>"
)
@register(OS.CISCO_NXOS, "show nve vni")
class ShowNveVniParser(BaseParser[ShowNveVniResult, "ShowNveVniResultWithNulls"]):
    """Parse 'show nve vni' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VXLAN})

    @classmethod
    def parse(cls, output: str) -> ShowNveVniResult:
        """Read the VNI table with optional flags."""
        vnis: dict[str, dict[str, VniEntry]] = {}
        vrfs: dict[str, dict[str, dict[str, VniEntry]]] = {}
        # A long bracketed VRF name can wrap before the closing bracket.
        output = re.sub(r"(\[[^\]\r\n]+)\r?\n[ \t]*([^\s\[]+\])", r"\1\2", output)
        for line in table_rows(
            output, _HEADER, ("Multicast-group", "State", "Mode", "Type", "Flags")
        ):
            match = _ROW.fullmatch(line)
            if not match:
                raise ValueError(f"Invalid VNI row: {line}")
            local, vni, group, state, mode, kind, flags = match.groups()
            entry = VniEntry()
            if reported(state):
                entry["state"] = state
            if reported(mode):
                entry["mode"] = mode
            if reported(group):
                entry["multicast_group"] = group
            if flags and reported(flags):
                entry["flags"] = flags
            add_vni(vnis, vrfs, interface(local), vni, kind, entry, line)
        result = ShowNveVniResult()
        if vnis:
            result["vnis"] = vnis
        if vrfs:
            result["vrfs"] = vrfs
        if not result:
            raise ValueError("No VNIs")
        return result
