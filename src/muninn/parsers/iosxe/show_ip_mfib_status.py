"""Parse IOS-XE IPv4 and IPv6 MFIB status and interface tables."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import fields, interface
from muninn.parsers.iosxe._multicast import content_lines, read_fields
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_mfib_status import ShowIpMfibStatusResultWithNulls


class MfibInterface(TypedDict, total=False):
    """Interface status and CEF-based output settings."""

    status: str
    cef_output_configured: str
    cef_output_available: str


class Status(TypedDict, total=False):
    """Forwarding status, process details, and table counts."""

    configuration_status: str
    operational_status: str
    initialization_state: str
    total_signalling_packets_queued: int
    process_status: str
    process_status_code: int
    pid: int
    active_tables: int
    mrib_tables: int
    io_tables: int
    interfaces: dict[InterfaceName, MfibInterface]


class ShowIpMfibStatusResult(TypedDict):
    """MFIB status by address family."""

    address_families: dict[AddressFamily, Status]


_FIELDS = (
    r"Configuration Status: (?P<configuration_status>.+)",
    r"Operational Status: (?P<operational_status>.+)",
    r"Initialization State: (?P<initialization_state>.+)",
    r"Total signalling packets queued: (?P<total_signalling_packets_queued>.+)",
    r"Process Status: (?P<process_status>.+?)(?: - (?P<process_status_code>\S+))?"
    r"(?: - pid (?P<pid>\S+))?",
    r"Tables (?P<active_tables>(?i:n/a)|[^/ ]+)/(?P<mrib_tables>(?i:n/a)|[^/ ]+)"
    r"/(?P<io_tables>(?i:n/a)|[^/ ]+) \(active/mrib/io\)",
)
_NUMERIC = {
    "total_signalling_packets_queued",
    "process_status_code",
    "pid",
    "active_tables",
    "mrib_tables",
    "io_tables",
}


def _add_interface(
    interfaces: dict[str, MfibInterface], line: str, lines: Iterator[str]
) -> None:
    if INTERFACE_NAME_RE.fullmatch(line):
        tail = next(lines, "")
        if tail and INTERFACE_NAME_RE.fullmatch(tail.split()[0]):
            raise ValueError(f"Missing MFIB interface status: {line}")
        line += " " + tail
    match = re.fullmatch(
        rf"({INTERFACE_NAME})(?: +|(?=[A-Za-z]))"
        r"(?P<status>[^\[\]]*?) *"
        r"(?:\[ *(?P<cef_output_configured>[^,\[\]]*?) *,"
        r" *(?P<cef_output_available>[^,\[\]]*?) *\])?",
        line,
    )
    if not match or ("[" not in line and len(match["status"].split()) != 1):
        raise ValueError(f"Invalid MFIB interface: {line}")
    name = interface(match[1], line)
    if name in interfaces:
        raise ValueError(f"Duplicate MFIB interface: {line}")
    interfaces[name] = cast(MfibInterface, fields(match))


@register(OS.CISCO_IOSXE, "show ipv6 mfib interface")
@register(OS.CISCO_IOSXE, "show ipv6 mfib status")
@register(OS.CISCO_IOSXE, "show ip mfib status")
class ShowIpMfibStatusParser(
    BaseParser[ShowIpMfibStatusResult, "ShowIpMfibStatusResultWithNulls"]
):
    """Parse show ip mfib status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpMfibStatusResult:
        """Read process and table status under the address family heading."""
        families: dict[str, Status] = {}
        fields = None
        interfaces = None
        lines = iter(content_lines(output))
        for line in lines:
            if match := re.fullmatch(
                r"(\S+) Multicast Forwarding \(MFIB\) status:", line
            ):
                if match[1] in families:
                    raise ValueError(f"Duplicate MFIB status: {line}")
                fields = {}
                interfaces = None
                families[match[1]] = cast(Status, fields)
            elif fields is None:
                raise ValueError(f"Invalid MFIB status heading: {line}")
            elif interfaces is not None:
                _add_interface(interfaces, line, lines)
            elif " ".join(line.split()) == "MFIB interface status CEF-based output":
                heading = next(lines, "")
                if heading != "[configured,available]":
                    raise ValueError(f"Invalid CEF output heading: {heading}")
                interfaces = {}
                fields["interfaces"] = interfaces
            else:
                read_fields(fields, line, _FIELDS, _NUMERIC)
        if not families or not all(families.values()):
            raise ValueError("Missing MFIB status")
        if any(entry.get("interfaces") == {} for entry in families.values()):
            raise ValueError("Missing MFIB interfaces")
        return {"address_families": families}
