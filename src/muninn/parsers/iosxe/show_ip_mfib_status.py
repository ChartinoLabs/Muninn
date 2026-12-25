"""Parse IOS-XE show ip mfib status."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import content_lines, read_fields
from muninn.registry import register
from muninn.schema import AddressFamily
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_mfib_status import ShowIpMfibStatusResultWithNulls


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
        for line in content_lines(output):
            if match := re.fullmatch(
                r"(\S+) Multicast Forwarding \(MFIB\) status:", line
            ):
                if match[1] in families:
                    raise ValueError(f"Duplicate MFIB status: {line}")
                fields = {}
                families[match[1]] = cast(Status, fields)
            elif fields is None:
                raise ValueError(f"Invalid MFIB status heading: {line}")
            else:
                read_fields(fields, line, _FIELDS, _NUMERIC)
        if not families or not all(families.values()):
            raise ValueError("Missing MFIB status")
        return {"address_families": families}
