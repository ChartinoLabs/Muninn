"""Parse 'show fex <id>' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._fabric import Field, blocks, boolean, insert, interface, read_fields, reported

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_fex_id import ShowFexIdResultWithNulls


FexId = Annotated[str, SchemaDoc("Fabric extender number.")]


class FabricInterface(TypedDict, total=False):
    """Link status and traffic state of a fabric interface."""

    status: str
    state: str


class FabricExtenderDetail(TypedDict, total=False):
    """Extender inventory, pinning, FCoE, and fabric interfaces."""

    description: str
    state: str
    fex_version: str
    switch_version: str
    serial_number: str
    model: str
    part_number: str
    pinning_mode: str
    max_links: int
    control_traffic_port: str
    fcoe_admin: bool
    fcoe_oper: bool
    fcoe_fex_aa_configured: bool
    fabric_interfaces: dict[InterfaceName, FabricInterface]


class ShowFexIdResult(TypedDict):
    """Fabric extender details by number."""

    fexes: dict[FexId, FabricExtenderDetail]


_HEADER = re.compile(r"FEX:\s*(\d+)\s+Description:\s*(.*?)\s+state:\s*(.+)")
_FIELDS: dict[str, Field] = {
    "Description": ("description", str),
    "state": ("state", str),
    "FEX version": ("fex_version", str),
    "Switch version": ("switch_version", str),
    "Extender Serial": ("serial_number", str),
    "Extender Model": ("model", str),
    "Part No": ("part_number", str),
    "Pinning-mode": ("pinning_mode", str),
    "Max-links": ("max_links", int),
    "Fabric port for control traffic": ("control_traffic_port", interface),
    "FCoE Admin": ("fcoe_admin", boolean),
    "FCoE Oper": ("fcoe_oper", boolean),
    "FCoE FEX AA Configured": ("fcoe_fex_aa_configured", boolean),
}


def _interfaces(lines: list[str]) -> dict[str, FabricInterface]:
    interfaces: dict[str, FabricInterface] = {}
    for line in lines:
        match = re.fullmatch(r"(\S+) - Interface (.+)\. State:\s*(.*)", line)
        if not match:
            raise ValueError(f"Invalid fabric interface: {line}")
        entry = FabricInterface()
        if reported(match[2]):
            entry["status"] = match[2]
        if reported(match[3]):
            entry["state"] = match[3]
        insert(interfaces, interface(match[1]), entry, line)
    return interfaces


def _fields(header: re.Match[str], lines: list[str]) -> FabricExtenderDetail:
    fields = [f"Description: {header[2]}", f"state: {header[3]}"]
    for line in lines:
        # Some releases use nonbreaking spaces between the paired fields.
        fields.extend(
            re.split(
                r"\s+\[(?=Switch version:)|,\s+(?=Part No:)|\s+(?=Max-links:)",
                line.removesuffix("]"),
            )
        )
    return cast(FabricExtenderDetail, read_fields(fields, _FIELDS))


@register(OS.CISCO_NXOS, r"show fex (?P<id>\d+)", doc_template="show fex <id>")
class ShowFexIdParser(BaseParser[ShowFexIdResult, "ShowFexIdResultWithNulls"]):
    """Parse 'show fex <id>' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFexIdResult:
        """Separate fabric interface rows from inventory and control fields."""
        fexes: dict[str, FabricExtenderDetail] = {}
        for header, lines in blocks(output, "FEX:"):
            match = _HEADER.fullmatch(header)
            if not match:
                raise ValueError(f"Invalid FEX header: {header}")
            if "Fabric interface state:" in lines:
                index = lines.index("Fabric interface state:")
                entry = _fields(match, lines[:index])
                entry["fabric_interfaces"] = _interfaces(lines[index + 1 :])
            else:
                entry = _fields(match, lines)
            insert(fexes, match[1], entry, header)
        return ShowFexIdResult(fexes=fexes)
