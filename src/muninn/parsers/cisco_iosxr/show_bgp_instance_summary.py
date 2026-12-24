"""Parse IOS-XR show bgp instance <instance> all all summary."""

from ipaddress import ip_address
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new, placeholder
from muninn.parsers.cisco_iosxr.show_bgp_instance_all_summary import (
    InstanceName,
    ProcessEntry,
)
from muninn.registry import register
from muninn.schema import AddressFamily, NeighborAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_instance_summary import ResultWithNulls


class Neighbor(TypedDict):
    """Neighbor counters and either the state or received prefix count."""

    spk: int
    remote_as: str
    msg_rcvd: int
    msg_sent: int
    tbl_ver: int
    in_queue: int
    out_queue: int
    up_down: NotRequired[str]
    state: NotRequired[str]
    prefixes_received: NotRequired[int]


class Summary(TypedDict, total=False):
    """BGP table and speaker versions for one scope."""

    router_id: str
    local_as: str
    generic_scan_interval_seconds: int
    non_stop_routing: str
    table_state: str
    table_id: str
    rd_version: int
    nexthop_route_policy: str
    main_routing_table_version: int
    nsr_initial_initsync_version: str
    nsr_issu_sync_group_versions: str
    scan_interval_seconds: int
    operation_mode: str
    process: ProcessEntry
    neighbors: dict[NeighborAddress, Neighbor]


class Vrf(Summary):
    """VRF identification and summary."""

    state: str
    route_distinguisher: NotRequired[str]
    vrf_id: NotRequired[str]


class Instance(TypedDict):
    """Tables grouped by the printed family or VRF headings."""

    instance_id: int
    address_families: NotRequired[dict[AddressFamily, Summary]]
    vrfs: NotRequired[dict[VrfName, Vrf]]


class Result(TypedDict, total=False):
    """Instance summaries or a standalone table without an instance heading."""

    instances: dict[InstanceName, Instance]
    summary: Summary


def _neighbors(lines: Lines) -> dict[str, Neighbor]:
    neighbors: dict[str, Neighbor] = {}
    while lines.line and not lines.line.startswith(
        ("Address Family:", "VRF:", "BGP instance ")
    ):
        raw = lines.line
        address, *rest = raw.split(maxsplit=1)
        try:
            ip_address(address)
        except ValueError as exc:
            raise ValueError(raw) from exc
        check_new(neighbors, address, raw)
        # A long IPv6 address occupies a line of its own.
        if not rest:
            lines.require(r"[\da-fA-F:]+:[\da-fA-F:]+")
        prefix = r"\S+\s+" if rest else ""
        row = lines.require(
            prefix + r"(\d+)\s+(\d+(?:\.\d+)?)\s+(\d+)\s+(\d+)\s+(\d+)\s+"
            r"(\d+)\s+(\d+)\s+(\S+)\s+(.+)"
        )
        entry = Neighbor(
            spk=int(row[1]),
            remote_as=row[2],
            msg_rcvd=int(row[3]),
            msg_sent=int(row[4]),
            tbl_ver=int(row[5]),
            in_queue=int(row[6]),
            out_queue=int(row[7]),
        )
        if not placeholder(row[8]):
            entry["up_down"] = row[8]
        if row[9].isdigit():
            entry["prefixes_received"] = int(row[9])
        elif not placeholder(row[9]):
            entry["state"] = row[9]
        neighbors[address] = entry
    return neighbors


def _speaker(lines: Lines) -> ProcessEntry:
    lines.require(
        r"Process\s+RcvTblVer\s+bRIB/RIB\s+LabelVer\s+ImportVer\s+SendTblVer\s+StandbyVer"
    )
    row = lines.require(r"Speaker\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)")
    return ProcessEntry(
        rcv_tbl_ver=int(row[1]),
        brib_rib=int(row[2]),
        label_ver=int(row[3]),
        import_ver=int(row[4]),
        send_tbl_ver=int(row[5]),
        standby_ver=int(row[6]),
    )


def _summary(lines: Lines) -> Summary:
    summary: Summary = {}
    if router := lines.take(r"BGP router identifier (\S+), local AS number (\S+)"):
        summary.update(router_id=router[1], local_as=router[2])
    if generic := lines.take(r"BGP generic scan interval (\d+) secs"):
        summary["generic_scan_interval_seconds"] = int(generic[1])
    if nsr := lines.take(r"Non-stop routing is (.+)"):
        summary["non_stop_routing"] = nsr[1]
    if state := lines.take(r"BGP table state: (.+)"):
        summary["table_state"] = state[1]
    if table := lines.take(r"Table ID: (\S+)(?:\s+RD version: (\d+))?"):
        summary["table_id"] = table[1]
        if table[2]:
            summary["rd_version"] = int(table[2])
    policy = lines.take(r"BGP table nexthop route policy:(?: (.+))?")
    if policy and policy[1]:
        summary["nexthop_route_policy"] = policy[1]
    if version := lines.take(r"BGP main routing table version (\d+)"):
        summary["main_routing_table_version"] = int(version[1])
    _speaker_summary(lines, summary)
    return summary


def _speaker_summary(lines: Lines, summary: Summary) -> None:
    if sync := lines.take(r"BGP NSR Initial initsync version (.+)"):
        summary["nsr_initial_initsync_version"] = sync[1]
    if group := lines.take(r"BGP NSR/ISSU Sync-Group versions (.+)"):
        summary["nsr_issu_sync_group_versions"] = group[1]
    if scan := lines.take(r"BGP scan interval (\d+) secs"):
        summary["scan_interval_seconds"] = int(scan[1])
    if mode := lines.take(r"BGP is operating in (.+) mode\."):
        summary["operation_mode"] = mode[1]
    if lines.line.startswith("Process "):
        summary["process"] = _speaker(lines)
    if lines.take(
        r"Neighbor\s+Spk\s+AS\s+MsgRcvd\s+MsgSent\s+TblVer\s+InQ\s+OutQ\s+Up/Down\s+St/PfxRcd"
    ):
        if neighbors := _neighbors(lines):
            summary["neighbors"] = neighbors


def _vrf(lines: Lines, name: str) -> Vrf:
    vrf = lines.require(r"BGP VRF (\S+), state: (.+)")
    if vrf[1] != name:
        raise ValueError(vrf[0])
    rd = lines.take(r"BGP Route Distinguisher: (\S+)")
    identifier = lines.take(r"VRF ID: (\S+)")
    result = Vrf(**_summary(lines), state=vrf[2])
    if rd and not placeholder(rd[1]):
        result["route_distinguisher"] = rd[1]
    if identifier:
        result["vrf_id"] = identifier[1]
    return result


def _instance(lines: Lines, number: int) -> Instance:
    entry = Instance(instance_id=number)
    lines.require(r"=+")
    while header := lines.take(r"(Address Family|VRF): (.+)"):
        lines.require(r"-+")
        name = header[2]
        if header[1] == "VRF":
            vrfs = entry.setdefault("vrfs", {})
            check_new(vrfs, name, header[0])
            vrfs[name] = _vrf(lines, name)
        else:
            families = entry.setdefault("address_families", {})
            check_new(families, name, header[0])
            families[name] = _summary(lines)
    return entry


@register(OS.CISCO_IOSXR, "show bgp instance all all all summary")
@register(OS.CISCO_IOSXR, r"show bgp instance (?P<instance>\S+) all all summary")
class ShowBgpInstanceSummaryParser(BaseParser[Result, "ResultWithNulls"]):
    """Read BGP instance summaries across all address families."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Keep each instance and table independent."""
        lines = Lines(output)
        result: Result = {}
        if lines.line.startswith("BGP router identifier "):
            result["summary"] = _summary(lines)
        while header := lines.take(r"BGP instance (\d+): '([^']+)'"):
            instances = result.setdefault("instances", {})
            check_new(instances, header[2], header[0])
            instances[header[2]] = _instance(lines, int(header[1]))
        if lines.line or not result:
            raise ValueError(lines.line or "Missing BGP instance summary")
        return result
