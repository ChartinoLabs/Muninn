"""Parse ArubaOS 'show ipv6 interface brief' output."""

import re
from ipaddress import IPv6Interface
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.aruba_arubaos._arubaos_fields import (
    insert,
    interface,
    interface_rows,
    lines,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_arubaos.show_ipv6_interface_brief import (
        ShowIpv6InterfaceBriefResultWithNulls,
    )


class Ipv6InterfaceBriefEntry(TypedDict, total=False):
    """Interface states and assigned IPv6 addresses with prefix lengths."""

    status: str
    protocol: str
    ipv6_addresses: list[str]


class ShowIpv6InterfaceBriefResult(TypedDict):
    """IPv6 summary by interface."""

    interfaces: dict[InterfaceName, Ipv6InterfaceBriefEntry]


_HEADER = "Interface [Status/Protocol]"
_ROW = re.compile(
    r"(\S+(?: \S+)*)\s+\[\s*(N/A|[^/\]]*?)\s*/\s*(N/A|[^/\]]*?)\s*\]", re.I
)


def _address(entry: Ipv6InterfaceBriefEntry, row: str) -> None:
    address = row.strip()
    if address.lower() == "unassigned" or not populated(address):
        return
    try:
        IPv6Interface(address)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv6 address: {row}") from exc
    addresses = entry.setdefault("ipv6_addresses", [])
    if address in addresses:
        raise ValueError(f"Duplicate IPv6 address: {row}")
    addresses.append(address)


@register(OS.ARUBA_ARUBAOS, "show ipv6 interface brief")
class ShowIpv6InterfaceBriefParser(
    BaseParser[ShowIpv6InterfaceBriefResult, "ShowIpv6InterfaceBriefResultWithNulls"]
):
    """Parse 'show ipv6 interface brief'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6InterfaceBriefResult:
        """Associate indented addresses with the preceding interface."""
        interfaces: dict[str, Ipv6InterfaceBriefEntry] = {}
        entry = None
        for row in interface_rows(lines(output, cls.command), _HEADER):
            if match := _ROW.fullmatch(row.strip()):
                name, status, protocol = match.groups()
                entry = Ipv6InterfaceBriefEntry()
                if populated(status.strip()):
                    entry["status"] = status.strip()
                if populated(protocol.strip()):
                    entry["protocol"] = protocol.strip()
                insert(interfaces, interface(name), entry, row)
            elif entry is not None and row[0].isspace():
                _address(entry, row)
            else:
                raise ValueError(f"Unexpected IPv6 interface row: {row}")
        return {"interfaces": interfaces}
