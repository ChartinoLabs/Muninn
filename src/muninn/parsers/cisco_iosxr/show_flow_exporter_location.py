"""Parse IOS XR show flow exporter <exporter> location <location>."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_flow_exporter_location import (
        ExportStatusWithNulls,
    )


class ExportStatus(TypedDict, total=False):
    """Operational state of one exporter at one location."""

    status: str
    flows_dropped: int
    packets_dropped: int


@register(
    OS.CISCO_IOSXR, r"show flow exporter (?P<exporter>\S+) location (?P<location>\S+)"
)
class ShowFlowExporterLocationParser(BaseParser[ExportStatus, "ExportStatusWithNulls"]):
    """Read operational status and drop counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ExportStatus:
        """Read operational status and drop counters."""
        if len(re.findall(r"(?m)^\s*Flow Exporter:", output)) != 1:
            raise ValueError("Expected one flow exporter")
        result: ExportStatus = {}
        for line in output.splitlines():
            if status := re.fullmatch(r"Status:\s*(.+)", line.strip()):
                result["status"] = status[1]
            elif drops := re.match(r"(Flows|Packets) dropped:\s*(\d+)", line.strip()):
                if drops[1] == "Flows":
                    result["flows_dropped"] = int(drops[2])
                else:
                    result["packets_dropped"] = int(drops[2])
        if not result:
            raise ValueError("No flow exporter status")
        return result
