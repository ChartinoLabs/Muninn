"""Parser for 'show sdwan omp summary' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines
from ._sdwan_tables import missing

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_omp_summary import (
        ShowSdwanOmpSummaryResultWithNulls,
    )


class ShowSdwanOmpSummaryResult(TypedDict):
    """Schema for 'show sdwan omp summary' parsed output.

    Keys are the device's field names with hyphens replaced by underscores;
    counters are integers.
    """

    oper_state: NotRequired[str]
    admin_state: NotRequired[str]
    personality: NotRequired[str]
    device_role: NotRequired[str]
    omp_uptime: NotRequired[str]
    routes_received: NotRequired[int]
    routes_installed: NotRequired[int]
    routes_sent: NotRequired[int]
    tlocs_received: NotRequired[int]
    tlocs_installed: NotRequired[int]
    tlocs_sent: NotRequired[int]
    services_received: NotRequired[int]
    services_installed: NotRequired[int]
    services_sent: NotRequired[int]
    mcast_routes_received: NotRequired[int]
    mcast_routes_installed: NotRequired[int]
    mcast_routes_sent: NotRequired[int]
    l2_services_received: NotRequired[int]
    l2_services_installed: NotRequired[int]
    l2_services_sent: NotRequired[int]
    l2_routes_received: NotRequired[int]
    l2_routes_installed: NotRequired[int]
    l2_routes_sent: NotRequired[int]
    hello_sent: NotRequired[int]
    hello_received: NotRequired[int]
    handshake_sent: NotRequired[int]
    handshake_received: NotRequired[int]
    alert_sent: NotRequired[int]
    alert_received: NotRequired[int]
    inform_sent: NotRequired[int]
    inform_received: NotRequired[int]
    update_sent: NotRequired[int]
    update_received: NotRequired[int]
    policy_sent: NotRequired[int]
    policy_received: NotRequired[int]
    total_packets_sent: NotRequired[int]
    total_packets_received: NotRequired[int]
    vsmart_peers: NotRequired[int]
    vedge_peers: NotRequired[int]
    policy_queue: NotRequired[int]


_LINE_RE = re.compile(r"^(?P<key>[a-z][a-z0-9-]*)\s+(?P<value>\S.*?)\s*$")


@register(
    OS.CISCO_IOSXE,
    r"show tenant (?P<tenant>[^\s|]+) omp summary",
    doc_template="show tenant <tenant> omp summary",
)
@register(OS.CISCO_IOSXE, "show sdwan omp summary")
class ShowSdwanOmpSummaryParser(
    BaseParser[ShowSdwanOmpSummaryResult, "ShowSdwanOmpSummaryResultWithNulls"]
):
    """Parser for 'show sdwan omp summary' command.

    Example output:
        oper-state             UP
        admin-state            UP
        personality            vedge
        omp-uptime             0:00:15:51
        routes-received        2
        vsmart-peers           1
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanOmpSummaryResult:
        """Parse 'show sdwan omp summary' output."""
        result: dict[str, str | int] = {}
        tenant_view = re.search(r"(?im)show tenant \S+ omp summary\s*$", output)
        for line in cli_lines(output):
            match = _LINE_RE.match(line)
            key = match["key"].replace("-", "_") if match else ""
            if not match or key not in ShowSdwanOmpSummaryResult.__annotations__:
                if tenant_view:
                    raise ValueError(f"Invalid OMP summary row: {line}")
                continue
            value = match["value"]
            if tenant_view and key in result:
                raise ValueError(f"Duplicate OMP summary row: {line}")
            if value not in {"-", "--", "N/A"} and not (tenant_view and missing(value)):
                result[key] = int(value) if value.isdigit() else value
        if not result:
            msg = "No OMP summary fields parsed"
            raise ValueError(msg)
        return cast(ShowSdwanOmpSummaryResult, result)
