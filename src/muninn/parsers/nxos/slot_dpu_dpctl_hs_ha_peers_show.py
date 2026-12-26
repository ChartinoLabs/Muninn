"""Parse NX-OS HA configuration, peer state, and sync statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.parsers.nxos._fields import add_field, field_value
from muninn.parsers.nxos._multicast import aligned
from muninn.parsers.nxos._routing import row_fields
from muninn.parsers.nxos._tables import NUMBER, blocks, number_or_word
from muninn.patterns import IPV4_ADDRESS, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.slot_dpu_dpctl_hs_ha_peers_show import (
        SlotDpuDpctlHsHaPeersShowResultWithNulls,
    )


Statistic = Annotated[str, SchemaDoc("Statistic name as printed.")]
Reason = Annotated[str, SchemaDoc("Reason for skipping or freeing a session.")]


class Configuration(TypedDict, total=False):
    """HA configuration with explicit timer units."""

    ha_enabled: str
    flow_sync_enabled: str
    keepalive_interval_ms: int
    keepalive_timeout_ms: int
    delete_query_timeout_ms: int
    delete_query_idle_ms: int
    keepalive_up_update_seconds: int
    max_missed_keepalives: int


class Peer(TypedDict, total=False):
    """Remote keepalive state and message counters."""

    src_port: int
    dst_port: int
    state: str
    last_req_sent: int | str
    last_rsp_rcvd: int | str
    tx_count: int
    rx_count: int


class Keepalives(TypedDict, total=False):
    """Local HA endpoint and remote peers."""

    local_ha_ip: str
    local_ha_port: int
    keepalive_running: str
    peers: dict[NeighborAddress, Peer]


class Breakdown(TypedDict):
    """Session count with optional timing or flow disposition."""

    count: NotRequired[int]
    before_tx: NotRequired[int]
    after_tx: NotRequired[int]
    disposition: NotRequired[str]


class BulkStatistics(TypedDict):
    """Counters and indented breakdowns for one direction."""

    counters: dict[Statistic, int]
    skipped_entries: NotRequired[dict[Reason, Breakdown]]
    sessions_freed: NotRequired[dict[Reason, Breakdown]]


class BulkSync(TypedDict, total=False):
    """Bulk synchronization state, statistics, and timing."""

    tx_state: str
    bulk_sync_active: str
    local_sync_done: str
    peer_sync_done: str
    tx_statistics: BulkStatistics
    rx_statistics: BulkStatistics
    duration_ms: int


class EventStats(TypedDict, total=False):
    """Event counts by delivery attempt."""

    sent: dict[Statistic, int]
    resent: dict[Statistic, int]


class FlowSync(TypedDict, total=False):
    """Flow synchronization counters by direction and error."""

    tx_statistics: dict[Statistic, int]
    rx_statistics: dict[Statistic, int]
    error_statistics: dict[Statistic, int]


class Windowing(TypedDict, total=False):
    """Delete query iterations and batch statistics."""

    active: str
    iterations_complete: int
    batch_statistics: dict[Statistic, int]
    session_scan_statistics: dict[Statistic, int]


class SlotDpuDpctlHsHaPeersShowResult(TypedDict, total=False):
    """HA configuration and operational sections."""

    configuration: Configuration
    keepalives: Keepalives
    bulk_sync: BulkSync
    event_send_stats: EventStats
    flow_sync: FlowSync
    delete_query_windowing: Windowing


_ECHO = r"slot \d+ dpu \d+ dpctl hs ha peers show"
_PEERS = "Peer IP SrcPort DstPort State Last REQ Sent Last RSP Rcvd TX Count RX Count"
_PEER = re.compile(
    rf"({IPV4_ADDRESS})\s+(?P<src_port>{NUMBER})\s+(?P<dst_port>{NUMBER})\s+"
    r"(?P<state>\S+)(?:\s+(?P<last_req_sent>\S+)\s+(?P<last_rsp_rcvd>\S+)"
    rf"\s+(?P<tx_count>{NUMBER})\s+(?P<rx_count>{NUMBER}))?"
)


def _scalars(rows: list[str], schema: type) -> dict[str, object]:
    data: dict[str, object] = {}
    for row in rows:
        label, value = field_value(row)
        key = label.lower().replace(" ", "_")
        if m := re.fullmatch(r"(\S+) (ms|s)", value):
            key += "_ms" if m[2] == "ms" else "_seconds"
            value = m[1]
        if placeholder(value) and any(
            key + unit in schema.__annotations__ for unit in ("_ms", "_seconds")
        ):
            continue
        add_field(data, schema, key, value, row)
    return data


def _keepalives(rows: list[str]) -> Keepalives:
    start = next(
        (i for i, row in enumerate(rows) if " ".join(row.split()) == _PEERS), len(rows)
    )
    result = cast(Keepalives, _scalars(rows[:start], Keepalives))
    if start == len(rows):
        return result
    peers: dict[str, Peer] = {}
    starts = tuple(
        rows[start].index(label)
        for label in (
            "Peer IP",
            "SrcPort",
            "DstPort",
            "State",
            "Last REQ",
            "Last RSP",
            "TX Count",
            "RX Count",
        )
    )
    for row in rows[start + 1 :]:
        if SEPARATOR_DASH_SPACE_RE.fullmatch(row):
            continue
        if not (m := _PEER.fullmatch(aligned(row, starts))):
            raise ValueError(f"Invalid HA peer: {row}")
        entry = cast(
            Peer,
            row_fields(
                m,
                src_port=int,
                dst_port=int,
                last_req_sent=number_or_word,
                last_rsp_rcvd=number_or_word,
                tx_count=int,
                rx_count=int,
            ),
        )
        insert(peers, m[1], entry, row)
    if not peers:
        raise ValueError("Missing HA peers")
    result["peers"] = peers
    return result


def _breakdown(row: str) -> Breakdown:
    _, value = field_value(row)
    m = re.fullmatch(
        (
            rf"(?P<count>{NUMBER})(?: \(before_tx=(?P<before_tx>{NUMBER}),"
            rf" after_tx=(?P<after_tx>{NUMBER})\)"
            r"| \((?P<disposition>(?!before_tx=)[^)]+)\))?"
        ),
        value,
    )
    if not m:
        raise ValueError(f"Invalid session breakdown: {row}")
    return cast(Breakdown, row_fields(m, count=int, before_tx=int, after_tx=int))


def _statistics(rows: list[str]) -> BulkStatistics:
    result = BulkStatistics(counters={})
    parent = ""
    for row in rows:
        name, value = field_value(row)
        if row.startswith(" "):
            if parent in {"TX Skipped Entries", "RX Skipped Entries"}:
                reasons = result.setdefault("skipped_entries", {})
            elif parent == "Sessions Freed During Sync":
                reasons = result.setdefault("sessions_freed", {})
            else:
                raise ValueError(f"Orphaned breakdown: {row}")
            insert(reasons, name, _breakdown(row), row)
        else:
            parent = name
            if placeholder(value):
                continue
            if not value.isdecimal():
                raise ValueError(f"Invalid HA counter: {row}")
            insert(result["counters"], name, int(value), row)
    if not result["counters"]:
        raise ValueError("Missing HA counters")
    return result


def _status(rows: list[str], schema: type) -> dict[str, object]:
    start = next((i for i, row in enumerate(rows) if row.startswith("---")), len(rows))
    data = _scalars(rows[:start], schema)
    if start == len(rows):
        return data
    for heading, body in blocks(rows[start:], r"--- (.+) ---"):
        key = heading[1].lower().replace(" ", "_")
        if schema is BulkSync and key == "timing":
            for name, value in _scalars(body, BulkSync).items():
                insert(data, name, value, heading[0])
        elif key in schema.__annotations__ and key in {
            "tx_statistics",
            "rx_statistics",
            "sent",
            "resent",
            "error_statistics",
            "batch_statistics",
            "session_scan_statistics",
        }:
            stats = _statistics(body)
            if schema is not BulkSync and len(stats) > 1:
                raise ValueError(f"Unexpected nested counters: {body}")
            insert(
                data,
                key,
                stats if schema is BulkSync else stats["counters"],
                heading[0],
            )
        else:
            raise ValueError(f"Unexpected statistics: {heading[0]}")
    return data


_SECTIONS = {
    "HA Configuration": ("configuration", Configuration),
    "HA Keepalive Peers": ("keepalives", Keepalives),
    "Bulk Sync Status": ("bulk_sync", BulkSync),
    "HA Event Send Stats": ("event_send_stats", EventStats),
    "Flow Sync Status": ("flow_sync", FlowSync),
    "Delete Query Windowing": ("delete_query_windowing", Windowing),
}


@register(
    OS.CISCO_NXOS,
    r"slot (?P<slot>\d+) dpu (?P<dpu>\d+) dpctl hs ha peers show",
    doc_template="slot <slot> dpu <dpu> dpctl hs ha peers show",
)
class SlotDpuDpctlHsHaPeersShowParser(
    BaseParser[
        SlotDpuDpctlHsHaPeersShowResult, "SlotDpuDpctlHsHaPeersShowResultWithNulls"
    ]
):
    """Parse HA configuration, peer state, and sync statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.REDUNDANCY, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> SlotDpuDpctlHsHaPeersShowResult:
        """Parse the CLI output."""
        rows = lines(output, _ECHO, keep_indent=True)
        data: dict[str, object] = {}
        for header, body in blocks(rows, r"=== (.+) ==="):
            if header[1] not in _SECTIONS:
                raise ValueError(f"Unknown HA section: {header[0]}")
            key, schema = _SECTIONS[header[1]]
            entry = _keepalives(body) if schema is Keepalives else _status(body, schema)
            if not entry:
                raise ValueError(f"Missing HA data: {header[0]}")
            insert(data, key, entry, header[0])
        return cast(SlotDpuDpctlHsHaPeersShowResult, data)
