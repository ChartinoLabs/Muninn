"""Parse ArubaOS 'show ip interface brief' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.aruba_arubaos._arubaos_fields import (
    insert,
    interface,
    interface_rows,
    ipv4,
    lines,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_arubaos.show_ip_interface_brief import (
        ShowIpInterfaceBriefResultWithNulls,
    )


class InterfaceBriefEntry(TypedDict, total=False):
    """IPv4 addressing and interface states."""

    ip_address: str
    ip_netmask: str
    admin: str
    protocol: str


class ShowIpInterfaceBriefResult(TypedDict):
    """IPv4 summary by interface."""

    interfaces: dict[InterfaceName, InterfaceBriefEntry]


_HEADER = "Interface IP Address / IP Netmask Admin Protocol"
_ROW = re.compile(
    r"(\S+(?: \S+)*?)\s+(\S+|not set)\s+/\s+(\S+|not set)"
    r"(?:\s{2,}(\S+(?: \S+)*)(?:\s{2,}(\S+(?: \S+)*))?)?"
)


@register(OS.ARUBA_ARUBAOS, "show ip interface brief")
class ShowIpInterfaceBriefParser(
    BaseParser[ShowIpInterfaceBriefResult, "ShowIpInterfaceBriefResultWithNulls"]
):
    """Parse 'show ip interface brief'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowIpInterfaceBriefResult:
        """Read each interface, including those with unassigned addresses."""
        interfaces: dict[str, InterfaceBriefEntry] = {}
        rows = lines(output, cls.command)
        data = interface_rows(rows, _HEADER)
        protocol_offset = rows[0].index("Protocol") - rows[0].index("/")
        for row in data:
            match = _ROW.fullmatch(row.strip())
            if not match:
                raise ValueError(f"Invalid IPv4 interface row: {row}")
            name, address, mask, admin, protocol = match.groups()
            # A long name may shift the address and both state columns together.
            offset = match.start(4) - match[0].index("/", match.end(2))
            if protocol is None and offset >= protocol_offset:
                admin, protocol = None, admin
            entry = InterfaceBriefEntry()
            if ipv4(address, row):
                entry["ip_address"] = address
            if ipv4(mask, row):
                entry["ip_netmask"] = mask
            if populated(admin):
                entry["admin"] = admin
            if populated(protocol):
                entry["protocol"] = protocol
            insert(interfaces, interface(name), entry, row)
        return {"interfaces": interfaces}
