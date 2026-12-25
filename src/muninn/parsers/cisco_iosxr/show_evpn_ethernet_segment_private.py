"""Parse IOS-XR show evpn ethernet-segment private."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new, placeholder
from muninn.parsers.cisco_iosxr._l2_lines import l2_lines, number
from muninn.patterns import (
    INTERFACE_NAME,
    IPV4_ADDRESS,
    SEPARATOR_DASH,
    SEPARATOR_DASH_SPACE,
)
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from .show_evpn_ethernet_segment import ESI_RE, SegmentPort
from .show_evpn_ethernet_segment_detail import (
    SEGMENT_FIELDS,
    SegmentDetail,
    add_filter,
    segment_attribute,
)
from .show_evpn_evi_mac_private import BaseField, Event, parse_event

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_evpn_ethernet_segment_private import (
        ShowEvpnEthernetSegmentPrivateResultWithNulls,
    )


StatisticName = Annotated[str, SchemaDoc("EVPN ES statistic, such as RT or EAD/ES.")]
DiagnosticField = Annotated[str, SchemaDoc("Diagnostic or checkpoint field name.")]
RouteDistinguisher = Annotated[str, SchemaDoc("ES EAD route distinguisher.")]
MemberState = Annotated[str, SchemaDoc("VI member state.")]


class StateEvent(TypedDict):
    """One transition in the state chart."""

    time: str
    event: str
    values: list[str]
    marker: NotRequired[str]


class Counter(TypedDict):
    """Advertisement or withdrawal count and most recent argument."""

    count: NotRequired[int]
    last_time: NotRequired[str]
    last_arg: NotRequired[str]


class Statistic(TypedDict):
    """Per-operation ES statistics."""

    adv: NotRequired[Counter]
    wdw: NotRequired[Counter]


class RouteTargets(TypedDict):
    """ES EAD update for one route distinguisher."""

    num_rts: int
    route_targets: list[str]


class EadUpdate(TypedDict):
    """Reported route count and targets."""

    num_rds: int
    route_distinguishers: dict[RouteDistinguisher, RouteTargets]


class PrivateSegment(SegmentDetail):
    """Segment detail with private history, statistics, and diagnostics."""

    nexthop_markers: NotRequired[dict[NeighborAddress, str]]
    ac_debounce_ms: NotRequired[int]
    ac_debounce_status: NotRequired[str]
    object: NotRequired[str]
    base_info: NotRequired[dict[BaseField, str | int]]
    event_count: NotRequired[int]
    events: NotRequired[list[Event]]
    state_chart_event_count: NotRequired[int]
    state_chart_events: NotRequired[list[StateEvent]]
    statistics: NotRequired[dict[StatisticName, Statistic]]
    diagnostics: NotRequired[dict[DiagnosticField, str | int]]
    checkpoint: NotRequired[dict[DiagnosticField, str | int]]
    checkpoint_nexthops: NotRequired[dict[NeighborAddress, str]]
    vi_members: NotRequired[dict[MemberState, str]]
    es_ead_update: NotRequired[EadUpdate]


Segments = dict[SegmentPort, PrivateSegment]

_SEGMENT = (
    rf"({ESI_RE.pattern}|N/A|--?)\s+({INTERFACE_NAME})"
    rf"(?:\s+({IPV4_ADDRESS}|N/A|--?)(<?))?"
)
_PEER = rf"({IPV4_ADDRESS})\s*((?:\[[^\]]+\])+)"
_HEADINGS = {
    "Main port",
    "Topology",
    "Peering Details",
    "Service Carving Results",
    "EVPN-VPWS Service Carving Results",
    "Service Carving Synchronization",
    "Peer Updates",
    "Convergence",
    "Local SHG filters",
}


def _peer(entry: PrivateSegment, match: re.Match[str]) -> None:
    ip, info = match.groups()
    if info.startswith("[SCT: "):
        peers = entry.setdefault("peer_updates", {})
        info = info[6:-1]
    else:
        peers = entry.setdefault("peers", {})
    check_new(peers, ip, match[0])
    peers[ip] = info


def _attribute(entry: PrivateSegment, key: str, value: str, line: str) -> None:
    if not value and key in _HEADINGS:
        return
    if not value:
        raise ValueError(line)
    if key not in SEGMENT_FIELDS and key not in {
        "System-id",
        "Port key",
        "AC Debounce timer",
    }:
        raise ValueError(line)
    if placeholder(value):
        return
    if key in {"System-id", "Port key"}:
        field = "system_id" if key == "System-id" else "port_key"
        entry.setdefault("attributes", {})[field] = value
    elif key == "AC Debounce timer":
        timer = re.fullmatch(r"(\d+) msec \[(.+)\]", value)
        if not timer:
            raise ValueError(line)
        entry["ac_debounce_ms"] = int(timer[1])
        entry["ac_debounce_status"] = timer[2]
    elif key == "Peering Details" and (peer := re.fullmatch(_PEER, value)):
        _peer(entry, peer)
    else:
        segment_attribute(entry, key, value)


def _details(lines: Lines, entry: PrivateSegment) -> None:
    seen: set[str] = set()
    while lines.line and not lines.line.startswith(
        (
            "Object:",
            "Base info:",
            "EVPN ES ",
            "ES EAD Update",
            "Checkpoint Info:",
            "VI member info",
        )
    ):
        if lines.line.partition(":")[0].strip() in _DIAGNOSTICS:
            break
        if peer := lines.take(_PEER):
            _peer(entry, peer)
        elif label := lines.take(rf"(\d+)\s+: nexthop ({IPV4_ADDRESS})"):
            labels = entry.setdefault("remote_labels", {})
            check_new(labels, label[2], label[0])
            labels[label[2]] = int(label[1])
        elif filt := lines.take(r"\((\S+)\)\s+(\S+)(?:\s+: nexthop \S+)?"):
            if not placeholder(filt[2]):
                add_filter(entry, filt[0])
        elif row := lines.take(r"([^:]+?)\s*:\s*(.*)"):
            if row[1] in seen:
                raise ValueError(row[0])
            seen.add(row[1])
            try:
                _attribute(entry, row[1], row[2], row[0])
            except ValueError as exc:
                raise ValueError(row[0]) from exc
        else:
            break


def _base_info(lines: Lines) -> dict[str, str | int]:
    row = lines.require(
        r"Base info: version=(\S+), flags=(\S+), "
        r"(?:edt_ref_count=(\d+), )?type=(\d+), reserved=(\d+)"
    )
    base: dict[str, str | int] = {
        "version": row[1],
        "flags": row[2],
        "type": int(row[4]),
        "reserved": int(row[5]),
    }
    if row[3]:
        base["edt_ref_count"] = int(row[3])
    return base


def _state_chart(lines: Lines) -> list[StateEvent]:
    lines.require(SEPARATOR_DASH)
    lines.require(r"Time\s+Event\s+Value\(s\)\s+Value\(s\)")
    lines.require(r"=+\s+=+\s+=+\s+=+")
    events: list[StateEvent] = []
    while row := lines.take(
        r"([A-Za-z]{3}\s+\d+ [\d:.]+)\s+(.+?)\s+"
        r"(?:\[([^\]]+)\]\s+)?(0x[\da-fA-F]+)\s+(0x[\da-fA-F]+)"
    ):
        event = StateEvent(time=row[1], event=row[2], values=[row[4], row[5]])
        if row[3]:
            event["marker"] = row[3]
        events.append(event)
    return events


def _history(lines: Lines, entry: PrivateSegment) -> None:
    if obj := lines.take(r"Object: (.+)"):
        entry["object"] = obj[1]
    if lines.line.startswith("Base info:"):
        entry["base_info"] = _base_info(lines)
    if header := lines.take(r"EVPN ES event history\s+\[Num events: (\d+)\]"):
        entry["event_count"] = int(header[1])
        lines.require(SEPARATOR_DASH)
        lines.require(r"Time\s+Event\s+Flags\s+Flags")
        lines.require(r"=+\s+=+\s+=+\s+=+")
        entry["events"] = []
        while not lines.take(SEPARATOR_DASH):
            event = parse_event(lines.require(".+")[0])
            event["event"] = event["event"].strip()
            entry["events"].append(event)
    if chart := lines.take(r"EVPN ES state chart history\s+\[Total events: (\d+)\]"):
        entry["state_chart_event_count"] = int(chart[1])
        entry["state_chart_events"] = _state_chart(lines)


def _counter(text: str, line: str) -> Counter:
    row = re.fullmatch(r"(\S+)\s+(?:(\d+/\d+ [\d:.]+|\S+)\s+)?(\S+)", text)
    if not row:
        raise ValueError(line)
    counter = Counter()
    if not placeholder(row[1]):
        counter["count"] = number(row[1], line)
    if not placeholder(row[3]):
        if not re.fullmatch(r"[\da-fA-F]{8}", row[3]):
            raise ValueError(line)
        counter["last_arg"] = row[3]
    if row[2] and not placeholder(row[2]):
        counter["last_time"] = row[2]
    return counter


def _statistics(lines: Lines) -> dict[str, Statistic]:
    lines.require(r"\|Adv\s+\|Wdw")
    lines.require(r"(?:\|\s+Cnt Last Time\s+Last Arg){2}")
    stats: dict[str, Statistic] = {}
    while not lines.take(SEPARATOR_DASH):
        row = lines.require(r"([^|]+)\|([^|]*)\|([^|]*)")
        name = row[1].strip()
        check_new(stats, name, row[0])
        stat = Statistic()
        if row[2].strip():
            stat["adv"] = _counter(row[2].strip(), row[0])
        if row[3]:
            stat["wdw"] = _counter(row[3].strip(), row[0])
        if not stat:
            raise ValueError(row[0])
        stats[name] = stat
    return stats


_DIAGNOSTICS = {
    "Diagnostic ESI": "esi",
    "Interface Name": "interface_name",
    "Diagnostic Ifh": "ifh",
    "Diagnostic Flag": "flag",
    "DiagnosticES-RT": "es_rt",
    "Port Key": "port_key",
    "MAC winner": "mac_winner",
    "Number of EVIs": "number_of_evis",
    "Recovery Timer": "recovery_timer",
    "Peering Timer": "peering_timer",
    "Carving Timer": "carving_timer",
    "AC Dbnc Timer": "ac_debounce_timer",
    "RT Advertised": "rt_advertised",
    "ESI Advertised": "esi_advertised",
    "MSTi state mask": "msti_state_mask",
    "HRW MSTi Set": "hrw_msti_set",
    "ES EAD Pulse": "es_ead_pulse",
    "MP Advertised": "mp_advertised",
    "NVE AnycastVTEP": "nve_anycast_vtep",
    "NVE Ingr-Replic": "nve_ingr_replic",
    "Peering Done": "peering_done",
    "Carving Done": "carving_done",
    "Inval/RedundFWD": "inval_redund_fwd",
    "Inval/Redund NH": "inval_redund_nh",
    "Chkpt ObjId": "checkpoint_obj_id",
    "MSTi Mask": "msti_mask",
    "Peering Chkpt": "peering_checkpoint",
    "Peering Block": "peering_block",
    "Rest Chkpt ES St": "rest_checkpoint_es_state",
    "PFI Down": "pfi_down",
    "RedundFWD": "redund_fwd",
    "Inval NH": "inval_nh",
    "CarvReadvertise": "carv_readvertise",
    "SubIfIMRegistrd": "subif_im_registered",
    "IfIMCRegistrd": "if_imc_registered",
    "IfPFIRegistrd": "if_pfi_registered",
    "CheckpointStale": "checkpoint_stale",
    "CheckpointRcvrd": "checkpoint_received",
    "MSTIFlushFlood": "msti_flush_flood",
    "MIPConvertPend": "mip_convert_pending",
    "MSTI0 Adv": "msti0_adv",
    "MP Adv Blk'd": "mp_adv_blocked",
    "ACBckp Ref Pend": "ac_backup_ref_pending",
    "IF Type": "if_type",
    "Chkpt ES state": "checkpoint_es_state",
    "Forced State": "forced_state",
    "Last IM OC upd": "last_im_oc_update",
}


def _diagnostic(fields: dict[str, str | int], line: str) -> None:
    # XR aligns two fields on one line and leaves the colon off Rest Chkpt ES St.
    text = line.replace("Rest Chkpt ES St ", "Rest Chkpt ES St: ")
    for cell in re.split(r"\s{2,}(?=[A-Za-z][^:]+:)", text):
        label, _, value = cell.partition(":")
        key = _DIAGNOSTICS.get(label.strip())
        value = " ".join(value.split())
        if not key or not value:
            raise ValueError(line)
        if placeholder(value):
            continue
        check_new(fields, key, line)
        if key == "interface_name":
            value = canonical_interface_name(value, os=OS.CISCO_IOSXR)
        fields[key] = int(value) if value.isdigit() else value


def _diagnostics(lines: Lines, entry: PrivateSegment) -> None:
    checkpoint = False
    while lines.line and not lines.line.startswith("ES EAD Update"):
        if lines.take("Checkpoint Info:"):
            checkpoint = True
        elif lines.take(r"Nexthop Info\s*:"):
            peers = entry.setdefault("checkpoint_nexthops", {})
            while peer := lines.take(_PEER):
                check_new(peers, peer[1], peer[0])
                peers[peer[1]] = peer[2]
            checkpoint = False
        elif lines.take(r"VI member info\s*:"):
            members = entry.setdefault("vi_members", {})
            while member := lines.take(r"(\S+)\s*:\s*(\d+/\d+)"):
                check_new(members, member[1], member[0])
                members[member[1]] = member[2]
        elif row := lines.take(r".+:.+"):
            fields = (
                entry.setdefault("checkpoint", {})
                if checkpoint
                and not row[0].startswith(("Forced State", "Last IM OC upd"))
                else entry.setdefault("diagnostics", {})
            )
            _diagnostic(fields, row[0])
        else:
            break


def _update(lines: Lines) -> EadUpdate:
    count = lines.require(r"Num RDs:\s*:\s*(\d+)")
    update = EadUpdate(num_rds=int(count[1]), route_distinguishers={})
    while rd := lines.take(r"RD: (\S+), Num RTs: (\d+)\s+RT List:"):
        check_new(update["route_distinguishers"], rd[1], rd[0])
        targets = RouteTargets(num_rts=int(rd[2]), route_targets=[])
        while row := lines.take(r"[\d.]+:\d+(?:,\s*[\d.]+:\d+)*,?"):
            for target in row[0].rstrip(",").split(","):
                if target.strip() in targets["route_targets"]:
                    raise ValueError(row[0])
                targets["route_targets"].append(target.strip())
        update["route_distinguishers"][rd[1]] = targets
    return update


def _segment(lines: Lines, row: re.Match[str]) -> PrivateSegment:
    entry = PrivateSegment(nexthops=[])
    if row[3] and not placeholder(row[3]):
        entry["nexthops"].append(row[3])
    if not placeholder(row[1]):
        entry["esi"] = row[1]
    if row[4] and not placeholder(row[3]):
        entry["nexthop_markers"] = {row[3]: row[4]}
    while hop := lines.take(rf"({IPV4_ADDRESS})(<?)"):
        if hop[1] in entry["nexthops"]:
            raise ValueError(hop[0])
        entry["nexthops"].append(hop[1])
        if hop[2]:
            entry.setdefault("nexthop_markers", {})[hop[1]] = hop[2]
    _details(lines, entry)
    _history(lines, entry)
    if lines.take("EVPN ES Statistics"):
        entry["statistics"] = _statistics(lines)
    _diagnostics(lines, entry)
    if lines.take(r"ES EAD Update\s*:"):
        entry["es_ead_update"] = _update(lines)
    return entry


@register(OS.CISCO_IOSXR, "show evpn ethernet-segment private")
class ShowEvpnEthernetSegmentPrivateParser(
    BaseParser[Segments, "ShowEvpnEthernetSegmentPrivateResultWithNulls"]
):
    """Parse IOS-XR show evpn ethernet-segment private."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> Segments:
        """Read each segment and its private tables in CLI order."""
        lines = l2_lines(output)
        if lines.take("Legend:"):
            while lines.take(r"\S+\s+- .+"):
                pass
        lines.require(
            r"Ethernet Segment Id\s+Interface\s+(?:Nexthops \(\*stale\)|Originating IP)"
        )
        lines.require(SEPARATOR_DASH_SPACE)
        rows: Segments = {}
        while row := lines.take(_SEGMENT):
            name = canonical_interface_name(row[2], os=OS.CISCO_IOSXR)
            check_new(rows, name, row[0])
            rows[name] = _segment(lines, row)
        if lines.line or not rows:
            raise ValueError(lines.line or "Missing Ethernet segments")
        return rows
