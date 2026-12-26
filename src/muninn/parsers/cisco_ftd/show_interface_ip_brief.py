"""Parser for 'show interface ip brief' command on Cisco ASA and FTD."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._columns import MISSING, is_unset
from muninn.parsers.iosxe._fields import sparse_row
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_ftd.show_interface_ip_brief import (
        ShowAsaInterfaceIpBriefResultWithNulls,
        ShowInterfaceIpBriefResultWithNulls,
    )


class InterfaceBriefEntry(TypedDict):
    """Schema for a single interface entry."""

    ip_address: str
    ok: str
    method: str
    status: str
    protocol: str


class ShowInterfaceIpBriefResult(TypedDict):
    """Schema for 'show interface ip brief' parsed output."""

    interfaces: dict[InterfaceName, InterfaceBriefEntry]


class AsaInterfaceBriefEntry(TypedDict, total=False):
    """Schema for a single interface entry."""

    ip_address: str
    ok: str
    method: str
    status: str
    protocol: str


class ShowAsaInterfaceIpBriefResult(TypedDict):
    """Schema for 'show interface ip brief' parsed output."""

    interfaces: dict[InterfaceName, AsaInterfaceBriefEntry]


# Pattern for interface entries
# Interface  IP-Address  OK?  Method Status  Protocol
# Port-channel1.111  172.16.1.5  YES  manual up  up
# Port-channel3.212  unassigned  YES  unset  admin down  down
_INTERFACE_PATTERN = re.compile(
    r"^(?P<interface>\S+)\s+"
    rf"(?P<ip_address>{IPV4_ADDRESS}|unassigned)\s+"
    r"(?P<ok>YES|NO)\s+"
    r"(?P<method>\S+)\s+"
    r"(?P<status>up|down|admin down|administratively down)\s+"
    r"(?P<protocol>up|down)\s*$",
    re.IGNORECASE,
)
_ASA_ROW = re.compile(
    rf"(?P<interface>\S+)\s+(?P<ip_address>{IPV4_ADDRESS}|unassigned|{MISSING})\s+"
    r"(?P<ok>\S+)\s+(?P<method>\S+)\s+(?P<status>.+?)(?:\s+(?P<protocol>\S+))?",
    re.I,
)


def _aligned_row(line: str, gaps: tuple[int, ...]) -> str:
    # Keep the last two columns together when filling earlier blank cells.
    # A multiword status can occupy all the space before Protocol.
    status = line[gaps[-2] + 1 : gaps[-1]].strip()
    if not status:
        return sparse_row(line, gaps)
    if len(line) <= gaps[-1]:
        line += " -"
    return sparse_row(line, gaps[:-1])


def _rows(output: str, os: OS) -> list[str]:
    if os is OS.CISCO_FTD:
        return [row.strip() for row in output.splitlines()]
    rows = iter(cli_lines(output))
    gaps = ()
    result = []
    for line in rows:
        if line.split() == [
            "Interface",
            "IP-Address",
            "OK?",
            "Method",
            "Status",
            "Protocol",
        ]:
            gaps = tuple(m.start() - 1 for m in list(re.finditer(r"\S+", line))[1:])
            continue
        if " " not in line:
            line += " " + next(rows, "")
        if gaps:
            line = _aligned_row(line, gaps)
        result.append(line)
    return result


def _read_interfaces(output: str, os: OS) -> ShowAsaInterfaceIpBriefResult:
    """Respect the protocol column even when a multiword status ends the row."""
    interfaces: dict[str, AsaInterfaceBriefEntry] = {}
    asa = os is OS.CISCO_ASA
    pattern = _ASA_ROW if asa else _INTERFACE_PATTERN
    for line in _rows(output, os):
        match = pattern.fullmatch(line)
        if not match:
            if asa:
                raise ValueError(f"Invalid interface row: {line}")
            continue
        fields = match.groupdict()
        name = fields.pop("interface")
        if asa:
            name = canonical_interface_name(name, os=os)
            if name in interfaces:
                raise ValueError(f"Repeated interface: {line}")
            fields = {k: v for k, v in fields.items() if v and not is_unset(v)}
        else:
            fields["ok"] = fields["ok"].upper()
            fields["status"] = fields["status"].lower()
            fields["protocol"] = fields["protocol"].lower()
        interfaces[name] = cast(AsaInterfaceBriefEntry, fields)

    if not interfaces:
        raise ValueError("No interfaces found in output")
    return ShowAsaInterfaceIpBriefResult(interfaces=interfaces)


@register(OS.CISCO_FTD, "show interface ip brief")
class ShowInterfaceIpBriefParser(
    BaseParser[ShowInterfaceIpBriefResult, "ShowInterfaceIpBriefResultWithNulls"]
):
    """FTD interface IP addresses and status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceIpBriefResult:
        """Return FTD rows with required protocol."""
        return cast(ShowInterfaceIpBriefResult, _read_interfaces(output, cls.os))


@register(OS.CISCO_ASA, "show interface ip brief")
class ShowAsaInterfaceIpBriefParser(
    BaseParser[ShowAsaInterfaceIpBriefResult, "ShowAsaInterfaceIpBriefResultWithNulls"]
):
    """ASA interface IP addresses and status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowAsaInterfaceIpBriefResult:
        """Return ASA rows including those without a protocol."""
        return _read_interfaces(output, cls.os)
