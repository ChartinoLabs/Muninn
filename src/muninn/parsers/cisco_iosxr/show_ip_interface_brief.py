"""Parse Cisco IOS-XR show ipv4 interface brief and its show ip alias."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import check_new, placeholder
from muninn.parsers.cisco_iosxr._igp_lines import MISSING, Lines
from muninn.parsers.cisco_iosxr._system_tables import columns, table_row
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ip_interface_brief import (
        ShowIpInterfaceBriefResultWithNulls,
    )


class IpInterfaceBriefEntry(TypedDict):
    """Schema for a single interface entry in 'show ip interface brief' output."""

    ip_address: NotRequired[str]
    interface_status: NotRequired[str]
    protocol_status: NotRequired[str]
    vrf_name: NotRequired[str]


class ShowIpInterfaceBriefResult(TypedDict):
    """Schema for 'show ip interface brief' parsed output.

    Dict-of-dicts keyed by interface name.
    """

    interfaces: dict[InterfaceName, IpInterfaceBriefEntry]


@register(OS.CISCO_IOSXR, "show ipv4 interface brief")
@register(OS.CISCO_IOSXR, "show ip interface brief")
class ShowIpInterfaceBriefParser(
    BaseParser[ShowIpInterfaceBriefResult, "ShowIpInterfaceBriefResultWithNulls"]
):
    """Parser for 'show ip interface brief' command on Cisco IOS-XR.

    Parses the tabular IP interface summary output into a dict-of-dicts
    keyed by interface name.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.INTERFACES,
        }
    )

    # Matches a data line in the IP interface brief table.
    # Columns: Interface  IP-Address  Status  Protocol  Vrf-Name
    _INTF_LINE = re.compile(
        r"^\s*(?P<name>\S+)"
        rf"\s+(?P<ip_address>{IPV4_ADDRESS}|unassigned)"
        r"\s+(?P<status>Up|Down|Shutdown)"
        r"\s+(?P<protocol>Up|Down)"
        r"\s+(?P<vrf>\S+)"
        r"\s*$",
        re.IGNORECASE,
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpInterfaceBriefResult:
        """Parse 'show ip interface brief' output on Cisco IOS-XR.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed IP interface brief information keyed by interface name.

        Raises:
            ValueError: If no interface entries can be parsed from the output.
        """
        interfaces: dict[str, IpInterfaceBriefEntry] = {}

        for line in output.splitlines():
            match = cls._INTF_LINE.match(line)
            if not match:
                continue

            name = canonical_interface_name(match.group("name"), os=OS.CISCO_IOSXR)
            entry = IpInterfaceBriefEntry(
                ip_address=match.group("ip_address"),
                interface_status=match.group("status").capitalize(),
                protocol_status=match.group("protocol").capitalize(),
                vrf_name=match.group("vrf"),
            )
            interfaces[name] = entry

        if not interfaces:
            return _without_vrf(output)

        return {"interfaces": interfaces}


def _brief_row(line: str, starts: list[int]) -> tuple[str, IpInterfaceBriefEntry]:
    # A long interface may push the address to the right. Use column offsets
    # for incomplete rows so a lone protocol state stays in its column.
    row = re.fullmatch(
        rf"(\S+)\s+({IPV4_ADDRESS}|unassigned|{MISSING})\s+"
        r"(\S+(?: \S+)*?)\s+(\S+)",
        line,
        re.I,
    )
    if row:
        name, address, status, protocol = row.groups()
    else:
        name, address, status, protocol = columns(line, *starts)
        if (
            not re.fullmatch(r"\S+\d\S*", name)
            or (
                address
                and not re.fullmatch(
                    rf"{IPV4_ADDRESS}|unassigned|{MISSING}", address, re.I
                )
            )
            or not (status or protocol)
            or len(protocol.split()) > 1
        ):
            raise ValueError(line)
    entry: IpInterfaceBriefEntry = {}
    if address and not placeholder(address):
        entry["ip_address"] = address
    if status and not placeholder(status):
        entry["interface_status"] = status
    if protocol and not placeholder(protocol):
        entry["protocol_status"] = protocol
    return canonical_interface_name(name, os=OS.CISCO_IOSXR), entry


def _without_vrf(output: str) -> ShowIpInterfaceBriefResult:
    lines = Lines(output)
    header = lines.require(r"Interface\s+IP-Address\s+Status\s+Protocol")[0]
    starts = [header.index(label) for label in ("IP-Address", "Status", "Protocol")]
    interfaces: dict[str, IpInterfaceBriefEntry] = {}
    while lines.line:
        line = table_row(lines, r"\S+\d\S*")
        name, entry = _brief_row(line, starts)
        check_new(interfaces, name, line)
        interfaces[name] = entry
    if not interfaces:
        raise ValueError("No interface entries found in output")
    return {"interfaces": interfaces}
