"""Parse Fortinet FortiOS 'get system ha status' output."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    Required,
    TypedDict,
    cast,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.fortinet_fortios._fortios_fields import (
    COUNTER,
    insert,
    lines,
    match_row,
    number,
    read_fields,
    read_row,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.get_system_ha_status import (
        GetSystemHaStatusResultWithNulls,
    )

Serial = Annotated[str, SchemaDoc("HA member serial number as printed.")]
ClusterIndex = Annotated[str, SchemaDoc("HA cluster index.")]
OperatingIndex = Annotated[str, SchemaDoc("Operating index in this virtual cluster.")]
VclusterId = Annotated[str, SchemaDoc("Virtual cluster number.")]


class Election(TypedDict):
    """One selection history event."""

    timestamp: str
    serial_number: str
    role: str
    reason: str


class Configuration(TypedDict, total=False):
    """Configuration synchronization report."""

    updated_seconds_ago: int
    status: str


class Usage(TypedDict, total=False):
    """Session count, CPU breakdown, and memory utilization."""

    updated_seconds_ago: int
    sessions: int
    average_cpu_user_percent: int
    average_cpu_nice_percent: int
    average_cpu_system_percent: int
    average_cpu_idle_percent: int
    memory_percent: int


class Port(TypedDict, total=False):
    """Heartbeat or monitored link statistics."""

    type: str
    speed: str
    status: str
    rx_bytes: int
    rx_packets: int
    rx_dropped: int
    rx_errors: int
    tx_bytes: int
    tx_packets: int
    tx_dropped: int
    tx_errors: int


class PortReport(TypedDict, total=False):
    """Interface observations for one member."""

    updated_seconds_ago: int
    interfaces: Required[dict[InterfaceName, Port]]


class Member(TypedDict):
    """HA membership with the cluster-wide role."""

    role: str
    name: str
    serial_number: str


class OperatingMember(TypedDict):
    """Membership in one virtual cluster."""

    role: str
    serial_number: str


class Vcluster(TypedDict):
    """Virtual cluster state and operating indexes."""

    state: str
    address: str
    members: NotRequired[dict[OperatingIndex, OperatingMember]]


class GetSystemHaStatusResult(TypedDict, total=False):
    """Cluster health, elections and reported HA statistics."""

    health_status: str
    warnings: list[str]
    model: str
    mode: str
    group: str
    debug: int
    cluster_uptime: str
    cluster_state_change_time: str
    selection_role: str
    selections: list[Election]
    ses_pickup: str
    ses_pickup_delay: str
    override: str
    configuration_status: dict[Serial, list[Configuration]]
    system_usage: dict[Serial, list[Usage]]
    hbdev: dict[Serial, list[PortReport]]
    mondev: dict[Serial, list[PortReport]]
    members: dict[ClusterIndex, Member]
    number_of_vclusters: int
    vclusters: dict[VclusterId, Vcluster]


_FIELDS = {
    r"HA Health Status:\s*(.*)": ("health_status",),
    r"Model: (.+)": ("model",),
    r"Mode: (.+)": ("mode",),
    r"Group: (\S+)": ("group",),
    r"Debug: (\S+)": ("debug",),
    r"Cluster Uptime: (.+)": ("cluster_uptime",),
    r"Cluster state change time: (.+)": ("cluster_state_change_time",),
    r"(\S+) selected using:": ("selection_role",),
    r"ses_pickup: (\S+), ses_pickup_delay=(\S+)": ("ses_pickup", "ses_pickup_delay"),
    r"override: (\S+)": ("override",),
    r"number of vcluster: (\S+)": ("number_of_vclusters",),
}
_SECTIONS = {
    "Configuration Status:": "configuration_status",
    "System Usage stats:": "system_usage",
    "HBDEV stats:": "hbdev",
    "MONDEV stats:": "mondev",
}
_REPORT = r"(\S+)\(updated (\S+) seconds ago\):\s*(.*)"
_USAGE = (
    r"sessions=(\S+), average-cpu-user/nice/system/idle="
    r"(\S+)%/(\S+)%/(\S+)%/(\S+)%, memory=(\S+)%"
)
_PORT = (
    r"(\S+): ([^/]+)/([^,]+), ([^,]+), rx-bytes/packets/dropped/errors="
    rf"({COUNTER})/({COUNTER})/({COUNTER})/({COUNTER}), "
    rf"tx=({COUNTER})/({COUNTER})/({COUNTER})/({COUNTER})"
)
_MEMBER = r"(\S+)\s*:\s*(.+?)\s*, (\S+), (?:HA )?cluster index = (\d+)"
_OPERATING = r"(\S+)\s*:\s*(\S+), (?:HA operating|operating cluster) index = (\d+)"
_ELECTION = r"<([^>]+)> (\S+) is selected as the (\S+) because (.+)"


def _port(report: PortReport, row: str) -> None:
    name, *values = match_row(_PORT, row).groups()
    port = Port()
    read_fields(
        cast(dict, port),
        Port,
        (
            "type",
            "speed",
            "status",
            "rx_bytes",
            "rx_packets",
            "rx_dropped",
            "rx_errors",
            "tx_bytes",
            "tx_packets",
            "tx_dropped",
            "tx_errors",
        ),
        tuple(values),
        row,
    )
    insert(report["interfaces"], name, port, row)


def _usage(row: str) -> Usage:
    usage = Usage()
    read_fields(
        cast(dict, usage),
        Usage,
        (
            "sessions",
            "average_cpu_user_percent",
            "average_cpu_nice_percent",
            "average_cpu_system_percent",
            "average_cpu_idle_percent",
            "memory_percent",
        ),
        match_row(_USAGE, row).groups(),
        row,
    )
    return usage


def _reports(rows: list[str], start: int, section: str, reports: dict) -> int:
    # Anonymized serials may be identical. These sections have no cluster index.
    i = start
    while i < len(rows) and (header := re.fullmatch(_REPORT, rows[i])):
        serial, seconds, status = header.groups()
        i += 1
        if section == "configuration_status":
            entry = Configuration()
            if populated(status):
                entry["status"] = status
        elif status or i == len(rows):
            raise ValueError(f"Invalid HA report: {header[0]}")
        elif section == "system_usage":
            entry = _usage(rows[i])
            i += 1
        else:
            entry = PortReport(interfaces={})
            while i < len(rows) and re.fullmatch(_PORT, rows[i]):
                _port(entry, rows[i])
                i += 1
            if not entry["interfaces"]:
                raise ValueError(f"Missing port statistics: {rows[i]}")
        if populated(seconds):
            entry["updated_seconds_ago"] = number(seconds, header[0])
        group = reports.setdefault(serial, [])
        if entry in group:
            raise ValueError(f"Repeated HA report: {header[0]}")
        group.append(entry)
    return i


def _cluster(
    result: GetSystemHaStatusResult, row: str, cluster: Vcluster | None
) -> Vcluster | None:
    if member := re.fullmatch(_MEMBER, row):
        role, name, serial, index = member.groups()
        entry = Member(role=role, name=name, serial_number=serial)
        insert(result.setdefault("members", {}), index, entry, row)
    elif heading := re.fullmatch(r"vcluster (\d+): (\S+) (\S+)", row):
        cluster = Vcluster(state=heading[2], address=heading[3])
        insert(result.setdefault("vclusters", {}), heading[1], cluster, row)
    elif cluster is not None and (operating := re.fullmatch(_OPERATING, row)):
        role, serial, index = operating.groups()
        insert(
            cluster.setdefault("members", {}),
            index,
            OperatingMember(role=role, serial_number=serial),
            row,
        )
    else:
        raise ValueError(f"Unexpected HA row: {row}")
    return cluster


@register(OS.FORTINET_FORTIOS, "get system ha status")
class GetSystemHaStatusParser(
    BaseParser[GetSystemHaStatusResult, "GetSystemHaStatusResultWithNulls"]
):
    """Parse 'get system ha status'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.REDUNDANCY, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> GetSystemHaStatusResult:
        """Read cluster elections, status reports and per-vcluster roles."""
        rows = lines(output)
        result = GetSystemHaStatusResult()
        cluster = None
        i = 0
        while i < len(rows):
            row = rows[i]
            i += 1
            if section := _SECTIONS.get(row):
                reports = {}
                insert(cast(dict, result), section, reports, row)
                i = _reports(rows, i, section, reports)
            elif warning := re.fullmatch(r"WARNING: (.+)", row):
                result.setdefault("warnings", []).append(warning[1])
            elif event := re.fullmatch(_ELECTION, row):
                result.setdefault("selections", []).append(
                    Election(
                        timestamp=event[1],
                        serial_number=event[2],
                        role=event[3],
                        reason=event[4],
                    )
                )
            elif not read_row(
                cast(dict, result), GetSystemHaStatusResult, _FIELDS, row
            ):
                cluster = _cluster(result, row, cluster)
        if "mode" not in result or not rows[0].startswith("HA Health Status:"):
            raise ValueError(f"Missing HA status: {rows[:3]}")
        if result.get("number_of_vclusters") == 0:
            result.setdefault("vclusters", {})
        return result
