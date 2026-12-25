"""Parse IOS-XE show ip pim interface count."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._multicast import (
    CELL,
    content_lines,
    counter_pair,
    table_rows,
    unset,
)
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_pim_interface_count import (
        ShowIpPimInterfaceCountResultWithNulls,
    )


class Interface(TypedDict, total=False):
    """PIM switching state and multicast packet counts."""

    address: str
    fs: str
    mpackets_in: int
    mpackets_out: int


class ShowIpPimInterfaceCountResult(TypedDict):
    """Packet counts by interface."""

    interfaces: dict[InterfaceName, Interface]


_ROW = re.compile(
    rf"(?:({CELL})\s+)?({INTERFACE_NAME})(?:(?:\s+|(?=[*A-Za-z]))({CELL}))?(?:\s+({CELL}))?"
)


def _interface(line: str) -> tuple[str, Interface]:
    match = _ROW.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid PIM interface count: {line}")
    address, name, fs, counts = match.groups("")
    if "/" in fs and not counts:
        fs, counts = "", fs
    incoming, outgoing = counter_pair(counts, line)
    entry = Interface()
    if not unset(address):
        entry["address"] = address
    if not unset(fs):
        entry["fs"] = fs
    if incoming is not None:
        entry["mpackets_in"] = incoming
    if outgoing is not None:
        entry["mpackets_out"] = outgoing
    return canonical_interface_name(name, os=OS.CISCO_IOSXE), entry


@register(OS.CISCO_IOSXE, "show ip pim interface count")
class ShowIpPimInterfaceCountParser(
    BaseParser[ShowIpPimInterfaceCountResult, "ShowIpPimInterfaceCountResultWithNulls"]
):
    """Parse show ip pim interface count."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpPimInterfaceCountResult:
        """Retain switching markers and separate input and output counts."""
        lines = content_lines(output, aligned=True)
        if [line.strip() for line in lines[:2]] == [
            "State: * - Fast Switched, D - Distributed Fast Switched",
            "H - Hardware Switching Enabled",
        ]:
            lines = lines[2:]
        interfaces: dict[str, Interface] = {}
        for line in table_rows(
            lines, "Address Interface FS Mpackets In/Out", wrap_column="FS"
        ):
            name, entry = _interface(line)
            add(interfaces, name, entry, line)
        return {"interfaces": interfaces}
