"""Parse IOS-XE show ip dhcp conflict output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._dhcp import check_new, cli_lines, missing
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_dhcp_conflict import (
        ShowIpDhcpConflictResultWithNulls,
    )

Address = Annotated[str, SchemaDoc("IPv4 address in conflict.")]


class Conflict(TypedDict):
    """Detection method and time for a DHCP conflict."""

    detection_method: NotRequired[str]
    detection_time: NotRequired[str]


class ShowIpDhcpConflictResult(TypedDict):
    """Conflicting addresses grouped by the reported VRF."""

    conflicts: NotRequired[dict[Address, Conflict]]
    vrfs: NotRequired[dict[VrfName, dict[Address, Conflict]]]


_HEADER = "IP address Detection method Detection time VRF"
_DATE = r"[A-Za-z]{3}\s+\d+\s+\d{4}\s+\d+:\d+"
_ROW = re.compile(
    rf"({IPV4_ADDRESS})\s+(?:(\S(?:.*?\S)?)\s+)?"
    rf"({_DATE}|-{{1,3}}|n/?a|none|unknown|not set)(?:\s+(not set|\S+))?",
    re.IGNORECASE,
)


def _row(line: str, header: str) -> tuple[str, str, str, str]:
    if header:
        start = header.rindex("Detection")
        # The VRF starts one space before its heading in the capture.
        end = header.index("VRF") - 1
        time = line[start:end].strip()
        if missing(time) or re.fullmatch(_DATE, time):
            method = header.index("Detection")
            address = line[:method].strip()
            vrf = line[end:].strip()
            if re.fullmatch(IPV4_ADDRESS, address) and (missing(vrf) or " " not in vrf):
                return address, line[method:start].strip(), time, vrf
    match = _ROW.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid DHCP conflict: {line}")
    return match[1], match[2] or "", match[3], match[4] or ""


@register(OS.CISCO_IOSXE, "show ip dhcp conflict")
class ShowIpDhcpConflictParser(
    BaseParser[ShowIpDhcpConflictResult, "ShowIpDhcpConflictResultWithNulls"]
):
    """Parse show ip dhcp conflict."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpConflictResult:
        """Collect conflict rows by VRF and IPv4 address."""
        result = ShowIpDhcpConflictResult()
        header = ""
        for raw in cli_lines(output, cls.command):
            line = raw.expandtabs().strip()
            if not line:
                continue
            if " ".join(line.split()) == _HEADER:
                header = line
                continue
            address, method, time, vrf = _row(line, header)
            if vrf and not missing(vrf):
                conflicts = result.setdefault("vrfs", {}).setdefault(vrf, {})
            else:
                conflicts = result.setdefault("conflicts", {})
            check_new(conflicts, address, line)
            entry = Conflict()
            if not missing(method):
                entry["detection_method"] = method
            if not missing(time):
                entry["detection_time"] = time
            conflicts[address] = entry
        if not result:
            raise ValueError("Missing DHCP conflicts")
        return result
