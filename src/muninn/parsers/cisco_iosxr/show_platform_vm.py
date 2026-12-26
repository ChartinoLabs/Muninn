"""Parse IOS-XR show platform vm."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import NodeLocation
from muninn.tags import ParserTag

from ._cli_lines import (
    Lines,
    check_new,
    interface_cells,
    placeholder,
    without_prompt,
    wrapped_row,
)

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_platform_vm import (
        ShowPlatformVmResultWithNulls,
    )


class VmNode(TypedDict):
    """Virtual machine role, partner, and software status."""

    node_type: str
    partner_name: NotRequired[str]
    sw_status: NotRequired[str]
    ip_address: NotRequired[str]


ShowPlatformVmResult = dict[NodeLocation, VmNode]


def _node(row: str, starts: list[int]) -> tuple[str, VmNode]:
    cells = re.split(r"\s{2,}", row)
    candidates = (
        [cells] if len(cells) == 5 else interface_cells(row, starts[0], *starts[1:])
    )
    for name, kind, partner, status, address in candidates:
        if name != row.split()[0] or not re.fullmatch(r"\d+/\S+", name):
            continue
        if not kind or " " in partner or " " in address:
            raise ValueError(row)
        entry = VmNode(node_type=kind)
        if partner and not placeholder(partner):
            entry["partner_name"] = partner
        if status and not placeholder(status):
            entry["sw_status"] = status
        if address and not placeholder(address):
            entry["ip_address"] = address
        return name, entry
    raise ValueError(row)


@register(OS.CISCO_IOSXR, "show platform vm")
class ShowPlatformVmParser(
    BaseParser[ShowPlatformVmResult, "ShowPlatformVmResultWithNulls"]
):
    """Parse show platform vm."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformVmResult:
        """Read show platform vm output."""
        lines = Lines(without_prompt(output))
        lines.require(r"Node name\s+Node type\s+Partner name\s+SW status\s+IP address")
        rule = lines.require(r"-+(?:\s+-+){4}")[0]
        starts = [m.start() for m in re.finditer("-+", rule)][1:]
        nodes: ShowPlatformVmResult = {}
        while lines.line:
            row = wrapped_row(lines, r"\d+/\S+", starts[0])
            name, entry = _node(row, starts)
            check_new(nodes, name, row)
            nodes[name] = entry
        if not nodes:
            raise ValueError("No VM nodes")
        return nodes
