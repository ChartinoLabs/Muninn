"""Parse IOS-XE show ip igmp snooping querier."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._igmp_snooping import port_name, unset
from muninn.patterns import IPV4_ADDRESS, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_igmp_snooping_querier import (
        ShowIpIgmpSnoopingQuerierResultWithNulls,
    )

QuerierAddress = Annotated[str, SchemaDoc("IGMP querier IP address.")]


class Querier(TypedDict):
    """IGMP version and port for a querier."""

    igmp_version: NotRequired[str]
    port: NotRequired[str]


class ShowIpIgmpSnoopingQuerierResult(TypedDict):
    """Queriers by VLAN and IP address."""

    vlans: dict[VlanId, dict[QuerierAddress, Querier]]


_ROW = re.compile(
    rf"(\d+)\s+({IPV4_ADDRESS})(?:\s+(not set|\S+))?(?:\s+(not set|\S+))?",
    re.IGNORECASE,
)


def _querier(version: str, port: str, line: str) -> Querier:
    entry = Querier()
    if not unset(version):
        entry["igmp_version"] = version
    if not unset(port):
        try:
            entry["port"] = port_name(port)
        except ValueError as exc:
            raise ValueError(f"Invalid querier port: {line}") from exc
    return entry


@register(OS.CISCO_IOSXE, "show ip igmp snooping querier")
class ShowIpIgmpSnoopingQuerierParser(
    BaseParser[
        ShowIpIgmpSnoopingQuerierResult, "ShowIpIgmpSnoopingQuerierResultWithNulls"
    ]
):
    """Parse the IGMP querier table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpSnoopingQuerierResult:
        """Read each querier in its VLAN scope."""
        vlans: dict[str, dict[str, Querier]] = {}
        port_column = None
        for raw in command_body(output, cls.command).splitlines():
            line = raw.expandtabs().strip()
            if not line or SEPARATOR_DASH_RE.fullmatch(line):
                continue
            if " ".join(line.split()) == "Vlan IP Address IGMP Version Port":
                port_column = line.index("Port")
                continue
            match = _ROW.fullmatch(line)
            if not match:
                raise ValueError(f"Invalid querier row: {line}")
            vlan, address, version, port = match.groups("")
            if port_column is not None and match.start(3) >= port_column:
                if port:
                    raise ValueError(f"Invalid querier row: {line}")
                version, port = "", version
            entries = vlans.setdefault(vlan, {})
            if address in entries:
                raise ValueError(f"Duplicate querier: {line}")
            entries[address] = _querier(version, port, line)
        if not vlans:
            raise ValueError("No IGMP snooping queriers found")
        return {"vlans": vlans}
