"""Parse IOS-XR show tcp detail pcb all output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import (
    Lines,
    check_new,
    placeholder,
    without_prompt,
)
from muninn.parsers.cisco_iosxr._system_tables import columns, integers
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_tcp_detail_pcb_all import (
        ShowTcpDetailPcbAllResultWithNulls,
    )


VrfId = Annotated[str, SchemaDoc("Hexadecimal VRF ID.")]
Pcb = Annotated[str, SchemaDoc("TCP protocol control block address.")]
TimerName = Annotated[str, SchemaDoc("TCP timer name.")]


class Timer(TypedDict):
    """Timer counters and next wakeup."""

    starts: NotRequired[int]
    wakeups: NotRequired[int]
    next_ms: NotRequired[int]


class FibLookupCache(TypedDict):
    """Cached forwarding information."""

    ifh: NotRequired[str]
    pd_ctx_size: NotRequired[int]
    pd_ctx_data: NotRequired[list[str]]
    num_labels: NotRequired[int]
    label_stack: NotRequired[list[str]]


class Connection(TypedDict):
    """Connection identifiers, endpoints, queues, timers and socket details."""

    connection_state: NotRequired[str]
    io_status: NotRequired[int]
    socket_status: NotRequired[int]
    established_at: NotRequired[str]
    so: NotRequired[str]
    tcpcb: NotRequired[str]
    pak_prio: NotRequired[str]
    tos: NotRequired[int]
    ttl: NotRequired[int]
    hash_index: NotRequired[int]
    local_host: NotRequired[str]
    local_port: NotRequired[int]
    local_app_pid: NotRequired[int]
    foreign_host: NotRequired[str]
    foreign_port: NotRequired[int]
    local_app_instance: NotRequired[str]
    spl_app_id: NotRequired[str]
    send_queue_bytes: NotRequired[int]
    max_send_queue_bytes: NotRequired[int]
    receive_queue_bytes: NotRequired[int]
    max_receive_queue_bytes: NotRequired[int]
    mis_ordered_bytes: NotRequired[int]
    receive_queue_packets: NotRequired[int]
    max_receive_queue_packets: NotRequired[int]
    timers: NotRequired[dict[TimerName, Timer]]
    iss: NotRequired[int]
    snduna: NotRequired[int]
    sndnxt: NotRequired[int]
    sndmax: NotRequired[int]
    sndwnd: NotRequired[int]
    sndcwnd: NotRequired[int]
    irs: NotRequired[int]
    rcvnxt: NotRequired[int]
    rcvwnd: NotRequired[int]
    rcvadv: NotRequired[int]
    srtt_ms: NotRequired[int]
    rtto_ms: NotRequired[int]
    rtv_ms: NotRequired[int]
    krtt_ms: NotRequired[int]
    min_rtt_ms: NotRequired[int]
    max_rtt_ms: NotRequired[int]
    ack_hold_time_ms: NotRequired[int]
    keepalive_time_seconds: NotRequired[int]
    syn_waittime_seconds: NotRequired[int]
    giveup_time_ms: NotRequired[int]
    retransmission_retries: NotRequired[int]
    retransmit_forever: NotRequired[bool]
    connect_retries_remaining: NotRequired[int]
    connect_retry_interval_seconds: NotRequired[int]
    state_flags: NotRequired[list[str]]
    feature_flags: NotRequired[list[str]]
    request_flags: NotRequired[list[str]]
    mss_bytes: NotRequired[int]
    peer_mss_bytes: NotRequired[int]
    min_mss_bytes: NotRequired[int]
    max_mss_bytes: NotRequired[int]
    rcv_window_scale: NotRequired[int]
    snd_window_scale: NotRequired[int]
    request_rcv_window_scale: NotRequired[int]
    request_snd_window_scale: NotRequired[int]
    timestamp_recent: NotRequired[int]
    timestamp_recent_age: NotRequired[int]
    timestamp_last_ack_sent: NotRequired[int]
    sack_blocks: NotRequired[list[str]]
    sack_holes: NotRequired[list[str]]
    socket_options: NotRequired[list[str]]
    socket_states: NotRequired[list[str]]
    socket_receive_buffer_states: NotRequired[list[str]]
    socket_send_buffer_states: NotRequired[list[str]]
    receive_low_watermark: NotRequired[int]
    receive_high_watermark: NotRequired[int]
    send_low_watermark: NotRequired[int]
    send_high_watermark: NotRequired[int]
    notify_threshold: NotRequired[int]
    sb_cc: NotRequired[int]
    so_qlen: NotRequired[int]
    so_q0len: NotRequired[int]
    so_qlimit: NotRequired[int]
    so_error: NotRequired[int]
    so_auto_rearm: NotRequired[int]
    pdus_in_buffer: NotRequired[int]
    fib_lookup_cache: NotRequired[FibLookupCache]
    peers_with_authentication_info: NotRequired[int]


class ShowTcpDetailPcbAllResult(TypedDict):
    """TCP control blocks by VRF ID and PCB address."""

    vrfs: dict[VrfId, dict[Pcb, Connection]]


_NUMBER = r"(\d+|--?|(?i:n/a|none|unknown))"

# Each pattern consumes the entire line. A missing line leaves its fields absent.
_NUMERIC_ROWS = (
    (
        r"Current send queue size in bytes: (\S+) \(max (\S+)\)",
        ("send_queue_bytes", "max_send_queue_bytes"),
    ),
    (
        r"Current receive queue size in bytes: (\S+) \(max (\S+)\)\s+"
        r"mis-ordered: (\S+) bytes",
        ("receive_queue_bytes", "max_receive_queue_bytes", "mis_ordered_bytes"),
    ),
    (
        r"Current receive queue size in packets: (\S+) \(max (\S+)\)",
        ("receive_queue_packets", "max_receive_queue_packets"),
    ),
    (r"iss: (\S+)\s+snduna: (\S+)\s+sndnxt: (\S+)", ("iss", "snduna", "sndnxt")),
    (
        r"sndmax: (\S+)\s+sndwnd: (\S+)\s+sndcwnd: (\S+)",
        ("sndmax", "sndwnd", "sndcwnd"),
    ),
    (
        r"irs: (\S+)\s+rcvnxt: (\S+)\s+rcvwnd: (\S+)\s+rcvadv: (\S+)",
        ("irs", "rcvnxt", "rcvwnd", "rcvadv"),
    ),
    (
        r"SRTT: (\S+) ms,\s+RTTO: (\S+) ms,\s+RTV: (\S+) ms,\s+KRTT: (\S+) ms",
        ("srtt_ms", "rtto_ms", "rtv_ms", "krtt_ms"),
    ),
    (r"minRTT: (\S+) ms,\s+maxRTT: (\S+) ms", ("min_rtt_ms", "max_rtt_ms")),
    (
        r"ACK hold time: (\S+) ms, Keepalive time: (\S+) sec, SYN waittime: (\S+) sec",
        ("ack_hold_time_ms", "keepalive_time_seconds", "syn_waittime_seconds"),
    ),
    (
        r"Connect retries remaining: (\S+), connect retry interval: (\S+) secs",
        ("connect_retries_remaining", "connect_retry_interval_seconds"),
    ),
    (
        r"Datagrams \(in bytes\): MSS (\S+), peer MSS (\S+),"
        r" min MSS (\S+), max MSS (\S+)",
        ("mss_bytes", "peer_mss_bytes", "min_mss_bytes", "max_mss_bytes"),
    ),
    (
        r"Window scales: rcv (\S+), snd (\S+), request rcv (\S+), request snd (\S+)",
        (
            "rcv_window_scale",
            "snd_window_scale",
            "request_rcv_window_scale",
            "request_snd_window_scale",
        ),
    ),
    (
        r"Timestamp option: recent (\S+), recent age (\S+), last ACK sent (\S+)",
        ("timestamp_recent", "timestamp_recent_age", "timestamp_last_ack_sent"),
    ),
    (
        rf"Socket receive buffer\s*: Low/High watermark {_NUMBER}/{_NUMBER}",
        ("receive_low_watermark", "receive_high_watermark"),
    ),
    (
        rf"Socket send buffer\s*: Low/High watermark {_NUMBER}/{_NUMBER},"
        r" Notify threshold (\S+)",
        ("send_low_watermark", "send_high_watermark", "notify_threshold"),
    ),
    (
        r"Socket misc info\s*: Rcv data size \(sb_cc\) (\S+), so_qlen (\S+),",
        ("sb_cc", "so_qlen"),
    ),
    (
        r"so_q0len (\S+), so_qlimit (\S+), so_error (\S+)",
        ("so_q0len", "so_qlimit", "so_error"),
    ),
    (r"so_auto_rearm (\S+)", ("so_auto_rearm",)),
    (
        r"Num of peers with authentication info: (\S+)",
        ("peers_with_authentication_info",),
    ),
)


_LIST_ROWS = {
    "State flags": "state_flags",
    "Feature flags": "feature_flags",
    "Request flags": "request_flags",
    "Socket options": "socket_options",
    "Socket states": "socket_states",
    "Socket receive buffer states": "socket_receive_buffer_states",
    "Socket send buffer states": "socket_send_buffer_states",
    "Sack blocks {start, end}": "sack_blocks",
    "Sack holes {start, end, dups, rxmit}": "sack_holes",
}


def _timers(lines: Lines, heading: str) -> dict[str, Timer]:
    timers: dict[str, Timer] = {}
    while row := lines.take(rf"(\S+)\s+{_NUMBER}\s+{_NUMBER}(?:\s+{_NUMBER})?"):
        check_new(timers, row[1], row[0])
        starts, wakeups, next_ms = row[2], row[3], row[4]
        if not next_ms and row.start(3) >= heading.index("Next"):
            _, starts, wakeups, next_ms = columns(
                row[0],
                heading.index("Starts"),
                heading.index("Wakeups"),
                heading.index("Next"),
            )
        timers[row[1]] = cast(
            Timer,
            integers(row[0], starts=starts, wakeups=wakeups, next_ms=next_ms or ""),
        )
    if not timers:
        raise ValueError(lines.line or "No TCP timer rows")
    return timers


def _cache(fib: re.Match[str], labels: re.Match[str]) -> FibLookupCache:
    cache = cast(
        FibLookupCache,
        {
            **integers(fib[0], pd_ctx_size=fib[2]),
            **integers(labels[0], num_labels=labels[1]),
        },
    )
    if not placeholder(fib[1]):
        cache["ifh"] = fib[1]
    if not placeholder(fib[3]):
        cache["pd_ctx_data"] = fib[3].split()
    if not placeholder(labels[2].strip()):
        cache["label_stack"] = labels[2].split()
    return cache


def _detail(lines: Lines) -> dict[str, object]:
    if heading := lines.take(r"Timer\s+Starts\s+Wakeups\s+Next\(msec\)"):
        return {"timers": _timers(lines, heading[0])}
    if lines.take("PDU information:"):
        pdu = lines.require(r"#PDU's in buffer: (\S+)")
        return dict(integers(pdu[0], pdus_in_buffer=pdu[1]))
    if fib := lines.take(
        r"FIB Lookup Cache:\s+IFH: (\S+)\s+PD ctx: size: (\S+)\s+data: (.+)"
    ):
        labels = lines.require(r"Num Labels: (\S+)\s+Label Stack:(.*)")
        return {"fib_lookup_cache": _cache(fib, labels)}
    if retry := lines.take(
        r"Giveup time: (\S+) ms, Retransmission retries: (\S+),"
        r" Retransmit forever: (TRUE|FALSE)"
    ):
        return {
            **integers(
                retry[0], giveup_time_ms=retry[1], retransmission_retries=retry[2]
            ),
            "retransmit_forever": retry[3] == "TRUE",
        }
    label, _, value = lines.line.partition(": ")
    if label in _LIST_ROWS and value:
        lines.require(".+")
        if value.lower() == "none":
            return {_LIST_ROWS[label]: []}
        return {} if placeholder(value) else {_LIST_ROWS[label]: value.split(", ")}
    for pattern, keys in _NUMERIC_ROWS:
        if row := lines.take(pattern):
            return dict(integers(row[0], **dict(zip(keys, row.groups(), strict=True))))
    raise ValueError(lines.line)


def _endpoints(lines: Lines, connection: Connection) -> None:
    fields = cast(dict[str, object], connection)
    if priority := lines.take(
        r"Pak Prio: (.+?), TOS: (\S+), TTL: (\S+), Hash index: (\S+)"
    ):
        if not placeholder(priority[1]):
            connection["pak_prio"] = priority[1]
        fields.update(
            integers(
                priority[0], tos=priority[2], ttl=priority[3], hash_index=priority[4]
            )
        )
    if local := lines.take(
        r"Local host: (\S+), Local port: (\S+) \(Local App PID: (\S+)\)"
    ):
        if not placeholder(local[1]):
            connection["local_host"] = local[1]
        fields.update(integers(local[0], local_port=local[2], local_app_pid=local[3]))
    if foreign := lines.take(r"Foreign host: (\S+), Foreign port: (\S+)"):
        if not placeholder(foreign[1]):
            connection["foreign_host"] = foreign[1]
        fields.update(integers(foreign[0], foreign_port=foreign[2]))
    if app := lines.take(
        rf"\(Local App PID/instance/SPL_APP_ID: {_NUMBER}/{_NUMBER}/{_NUMBER}\)"
    ):
        _application(connection, *app.groups(), app[0])


def _application(
    connection: Connection, pid: str, instance: str, app_id: str, line: str
) -> None:
    if not placeholder(pid):
        if "local_app_pid" in connection and connection["local_app_pid"] != int(pid):
            raise ValueError(line)
        connection["local_app_pid"] = int(pid)
    if not placeholder(instance):
        connection["local_app_instance"] = instance
    if not placeholder(app_id):
        connection["spl_app_id"] = app_id


def _connection(
    state: re.Match[str], pcb: re.Match[str], established: re.Match[str] | None
) -> Connection:
    connection = cast(
        Connection, integers(state[0], io_status=state[2], socket_status=state[3])
    )
    if not placeholder(state[1]):
        connection["connection_state"] = state[1]
    if not placeholder(pcb[2]):
        connection["so"] = pcb[2]
    if not placeholder(pcb[3]):
        connection["tcpcb"] = pcb[3]
    if established and not placeholder(established[1]):
        connection["established_at"] = established[1]
    return connection


@register(OS.CISCO_IOSXR, "show tcp detail pcb all")
class ShowTcpDetailPcbAllParser(
    BaseParser[ShowTcpDetailPcbAllResult, "ShowTcpDetailPcbAllResultWithNulls"]
):
    """Parse show tcp detail pcb all on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ShowTcpDetailPcbAllResult:
        """Return tcp detail pcb all data from the CLI output."""
        lines = Lines(without_prompt(output))
        vrfs: dict[str, dict[str, Connection]] = {}
        while lines.line:
            lines.require("=+")
            state = lines.require(
                r"Connection state is (.+?), I/O status: (\S+), socket status: (\S+)"
            )
            established = lines.take(r"Established at (.+)")
            pcb = lines.require(r"PCB (\S+), SO (\S+), TCPCB (\S+), vrfid (\S+),")
            blocks = vrfs.setdefault(pcb[4], {})
            check_new(blocks, pcb[1], pcb[0])
            connection = _connection(state, pcb, established)
            _endpoints(lines, connection)
            fields = cast(dict[str, object], connection)
            while lines.line and not lines.line.startswith("="):
                line = lines.line
                for key, value in _detail(lines).items():
                    check_new(fields, key, line)
                    fields[key] = value
            blocks[pcb[1]] = connection
        if not vrfs:
            raise ValueError("No TCP control blocks")
        return {"vrfs": vrfs}
