"""Parser for 'admin show sdr' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.admin_show_sdr import AdminShowSdrResultWithNulls

NodeLocation = Annotated[str, SchemaDoc("Node location.")]
SdrName = Annotated[str, SchemaDoc("Secure domain router name.")]


class AdminSdrNode(TypedDict):
    """Schema for one SDR virtual machine location."""

    ip_address: NotRequired[str]
    status: str
    boot_count: NotRequired[int]
    time_started: NotRequired[str]


class AdminSdr(TypedDict):
    """Schema for one Secure Domain Router."""

    nodes: dict[NodeLocation, AdminSdrNode]


class AdminShowSdrResult(TypedDict):
    """Schema for 'admin show sdr' parsed output."""

    sdrs: dict[SdrName, AdminSdr]


_NA_SENTINELS = frozenset({"", "N/A", "n/a", "NA", "-"})


@register(OS.CISCO_IOSXR, "admin show sdr")
class AdminShowSdrParser(BaseParser[AdminShowSdrResult, "AdminShowSdrResultWithNulls"]):
    """Parser for 'admin show sdr' on Cisco IOS-XR.

    Parses the System Admin view of each Secure Domain Router (SDR) on
    64-bit IOS-XR: the SDR name, then one row per SDR virtual machine with
    its internal IP address, status, boot count and start time.

    Example output::

        SDR: default-sdr
        Location     IP Address      Status           Boot Count  Time Started
        -----------------------------------------------------------------------
        0/RP0/VM1    192.0.2.10      RUNNING          2           09/04/2026 16:45:41
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    _SDR_PATTERN = re.compile(r"^SDR:\s*(?P<name>\S+)\s*$")

    _NODE_PATTERN = re.compile(
        r"^(?P<location>\d+/\S+)\s+(?P<ip>\S+)\s+(?P<status>\S.*?)"
        r"(?:\s+(?P<boot>\d+)"
        r"(?:\s+(?P<time>\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}:\d{2}))?)?\s*$"
    )

    @classmethod
    def _build_node(cls, match: re.Match[str]) -> AdminSdrNode:
        """Build a node entry from a table row match.

        Args:
            match: Regex match for one table row.

        Returns:
            Node entry holding only the fields present in the row.
        """
        node: AdminSdrNode = {"status": match.group("status")}
        ip = match.group("ip")
        if ip not in _NA_SENTINELS:
            node["ip_address"] = ip
        if match.group("boot") is not None:
            node["boot_count"] = int(match.group("boot"))
        if match.group("time") is not None:
            node["time_started"] = " ".join(match.group("time").split())
        return node

    @classmethod
    def parse(cls, output: str) -> AdminShowSdrResult:
        """Parse 'admin show sdr' output on Cisco IOS-XR.

        Args:
            output: Raw CLI output from command.

        Returns:
            SDRs keyed by name, each with its nodes keyed by location.

        Raises:
            ValueError: If no SDR node rows are found.
        """
        sdrs: dict[str, AdminSdr] = {}
        current: AdminSdr | None = None

        for line in output.splitlines():
            stripped = line.strip()
            if not stripped:
                continue

            sdr_match = cls._SDR_PATTERN.match(stripped)
            if sdr_match:
                current = sdrs.setdefault(sdr_match.group("name"), {"nodes": {}})
                continue

            if current is None:
                continue

            node_match = cls._NODE_PATTERN.match(stripped)
            if node_match:
                current["nodes"][node_match.group("location")] = cls._build_node(
                    node_match
                )

        if not any(sdr["nodes"] for sdr in sdrs.values()):
            msg = "No SDR node entries found in output"
            raise ValueError(msg)

        return AdminShowSdrResult(sdrs=sdrs)
