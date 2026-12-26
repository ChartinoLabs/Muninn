"""Parse IOS-XE QFP firewall session control blocks."""

import re
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import CELL, add, is_placeholder
from ._inspect import NUMBER, counters
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_feature_firewall_ucode_scb_detail import (  # noqa: E501
        ShowQfpFirewallUcodeScbDetailResultWithNulls,
    )


SessionId = Annotated[str, SchemaDoc("Hexadecimal session ID.")]


class TcpWindow(TypedDict, total=False):
    """TCP sequence or acknowledgment window, retaining zero-padded values."""

    isn: str
    last_ack: str
    next_seq: str
    next_ack: str
    window_size: int
    window_scale: int


class Tags(TypedDict, total=False):
    """Security group tags and NAT handles printed together."""

    sgt: int
    dgt: int
    nat_handles: list[str]


class Timer(TypedDict, total=False):
    """Timer wheel position and range information."""

    bucket: int
    flags: str
    func: int
    index: int
    wheel: str
    status: str
    num_buckets: int
    current: int
    mask: str
    gran: int
    flag: str
    ticks: int


class Session(TypedDict, total=False):
    """Firewall session header and detailed SCB fields."""

    source_address: str
    source_port: int
    destination_address: str
    destination_port: int
    protocol: int
    protocol_pair: Annotated[str, SchemaDoc("First parenthesized pair after proto.")]
    protocol_id: str
    protocol_name: str
    flags: str
    header_value: Annotated[int, SchemaDoc("Unlabeled number following the flags.")]
    pscb: str
    key1_flags: str
    bucket: int
    prev: str
    next: str
    fw_flags: list[str]
    resource_limit: str
    root_protocol: str
    alert_proto_state: str
    session_db_flags: str
    icmp_error_count: int
    unreachable_arrived: str
    scb_state: str
    next_timeout: int
    refcnt: int
    ha_nak_count: int
    rg: int
    hostdb: str
    l7: str
    stats: str
    child: str
    sequence_window: TcpWindow
    ack_window: TcpWindow
    tcp_flags: str
    tcp_proto: str
    l7_ooo_drop: str
    root_scb: str
    act_blk: str
    ingress_interface: str
    ingress_interface_id: int
    egress_interface: str
    egress_interface_id: int
    current_time: int
    create_timestamp: int
    last_access: int
    nat_out_local_address: str
    nat_out_local_port: int
    nat_in_global_address: str
    nat_in_global_port: int
    syncookie_fixup: str
    halfopen_linkage: list[str]
    cxsc_cft_fids: list[str]
    tw_timer: list[str]
    packets_per_session: int
    timer: Timer
    tags: list[Tags]
    flowdb_in2out: str
    in2out_alloc_epoch: int
    flowdb_out2in: str
    out2in_alloc_epoch: int
    ppe_tid: int
    icmp_err_time: int
    utd_context_id: int
    avc_class_stats: str
    vpn_id_src: int
    vpn_id_dst: int


class ShowQfpFirewallUcodeScbDetailResult(TypedDict):
    """Detailed firewall sessions indexed by session ID."""

    sessions: dict[SessionId, Session]


_NUM = rf"({NUMBER})"
_WORD = rf"({CELL})"
_HEADER = (
    rf"Session ID:\s*(\S+)\s+{_WORD} {_NUM} {_WORD} {_NUM} proto {_NUM} "
    rf"\({_WORD}\) \(([^:]+):{_WORD}\)\s+\[{_WORD}\] {_NUM}"
)


def _text(**values: str) -> dict[str, Any]:
    """Omit unreported fields without losing adjacent handles or flags."""
    return {key: value for key, value in values.items() if not is_placeholder(value)}


def _header(row: re.Match[str]) -> Session:
    return Session(
        **_text(
            source_address=row[2],
            destination_address=row[4],
            protocol_pair=row[7],
            protocol_id=row[8],
            protocol_name=row[9],
            flags=row[10],
        ),
        **counters(
            source_port=row[3],
            destination_port=row[5],
            protocol=row[6],
            header_value=row[11],
        ),
    )


def _control(lines: Lines, session: Session) -> None:
    if row := lines.take(rf"pscb\s*:\s*{_WORD},\s+key1_flags: {_WORD}"):
        session.update(**_text(pscb=row[1], key1_flags=row[2]))
    if row := lines.take(rf"bucket\s*:\s*{_NUM}, prev {_WORD}, next {_WORD}"):
        session.update(**counters(bucket=row[1]), **_text(prev=row[2], next=row[3]))
    if row := lines.take(rf"fw_flags: {_WORD}\s+{_WORD},"):
        if flags := [v for v in row.groups() if not is_placeholder(v)]:
            session["fw_flags"] = flags
    if limit := lines.value(r"(\S+-rsrc-limit)"):
        session["resource_limit"] = limit
    if row := lines.take(
        r"Root Protocol-(.+?) Alert Proto-State:(.+?) Session-db (.+)"
    ):
        session.update(
            **_text(
                root_protocol=row[1], alert_proto_state=row[2], session_db_flags=row[3]
            )
        )


def _state(lines: Lines, session: Session) -> None:
    if row := lines.take(rf"icmp_error count {_NUM} ureachable arrived: (.+)"):
        session.update(
            **counters(icmp_error_count=row[1]), **_text(unreachable_arrived=row[2])
        )
    if row := lines.take(rf"scb state: (.+?), nxt_timeout: {_NUM}, refcnt: {_NUM}"):
        session.update(
            **_text(scb_state=row[1]), **counters(next_timeout=row[2], refcnt=row[3])
        )
    if row := lines.take(rf"ha nak cnt: {_NUM},\s+rg: {_NUM}"):
        session.update(**counters(ha_nak_count=row[1], rg=row[2]))
    if row := lines.take(
        rf"hostdb: {_WORD}, L7: {_WORD}, stats: {_WORD}, child: {_WORD}"
    ):
        session.update(**_text(hostdb=row[1], l7=row[2], stats=row[3], child=row[4]))


def _windows(lines: Lines, session: Session) -> None:
    pattern = (
        rf"isn:\s+{_WORD}\s+last ack:\s+{_WORD}\s+next (seq|ack):\s+{_WORD}"
        rf"\s+wnd_size:\s+{_NUM}"
    )
    while row := lines.take(pattern):
        window = TcpWindow(
            **_text(isn=row[1], last_ack=row[2]), **counters(window_size=row[5])
        )
        if (scale := lines.number(r"wnd_scale:\s+(.+)")) is not None:
            window["window_scale"] = scale
        if row[3] == "seq" and "sequence_window" not in session:
            window.update(**_text(next_seq=row[4]))
            session["sequence_window"] = window
        elif row[3] == "ack" and "ack_window" not in session:
            window.update(**_text(next_ack=row[4]))
            session["ack_window"] = window
        else:
            raise ValueError(f"Duplicate TCP window: {row[0]}")
    if row := lines.take(
        rf"tcp flags:\s+{_WORD}\s+:\s+: proto: {_WORD}: l7 ooo drop {_WORD}"
    ):
        session.update(**_text(tcp_flags=row[1], tcp_proto=row[2], l7_ooo_drop=row[3]))
    if row := lines.take(rf"root scb: {_WORD} act_blk: {_WORD}"):
        session.update(**_text(root_scb=row[1], act_blk=row[2]))


def _path(lines: Lines, session: Session) -> None:
    if lines.next_line.startswith("ingress/egress intf:") and lines.next_line.endswith(
        ","
    ):
        lines.rows.appendleft(lines.comma_list(lines.rows.popleft()))
    if row := lines.take(
        rf"ingress/egress intf: {_WORD} \({_NUM}\), {_WORD} \({_NUM}\)"
    ):
        if not is_placeholder(row[1]):
            session["ingress_interface"] = canonical_interface_name(
                row[1], os=OS.CISCO_IOSXE
            )
        if not is_placeholder(row[3]):
            session["egress_interface"] = canonical_interface_name(
                row[3], os=OS.CISCO_IOSXE
            )
        session.update(
            **counters(ingress_interface_id=row[2], egress_interface_id=row[4])
        )
    if row := lines.take(
        rf"current time {_NUM} create tstamp: {_NUM} last access: {_NUM}"
    ):
        session.update(
            **counters(current_time=row[1], create_timestamp=row[2], last_access=row[3])
        )


def _nat(lines: Lines, session: Session) -> None:
    if row := lines.take(rf"nat_out_local_addr:port: {_WORD}:{_NUM}"):
        session.update(
            **_text(nat_out_local_address=row[1]), **counters(nat_out_local_port=row[2])
        )
    if row := lines.take(rf"nat_in_global_addr:port: {_WORD}:{_NUM}"):
        session.update(
            **_text(nat_in_global_address=row[1]), **counters(nat_in_global_port=row[2])
        )
    if row := lines.take(
        rf"syncookie fixup: {_WORD},\s+halfopen linkage: {_WORD} {_WORD}"
    ):
        session.update(**_text(syncookie_fixup=row[1]))
        if links := [v for v in row.groups()[1:] if not is_placeholder(v)]:
            session["halfopen_linkage"] = links
    while row := lines.take(rf"cxsc_cft_fid: {_WORD}"):
        if not is_placeholder(row[1]):
            session.setdefault("cxsc_cft_fids", []).append(row[1])


_TAGS = rf"SGT: (?P<sgt>{NUMBER}) DGT: (?P<dgt>{NUMBER}), NAT handles {_WORD} {_WORD}"


def _tags(row: re.Match[str]) -> Tags:
    tags = Tags(**counters(sgt=row["sgt"], dgt=row["dgt"]))
    if handles := [v for v in row.groups()[-2:] if not is_placeholder(v)]:
        tags["nat_handles"] = handles
    return tags


def _packets(lines: Lines, session: Session) -> None:
    if row := lines.take(rf"tw timer: {_WORD} {_WORD} {_WORD} {_WORD}"):
        if values := [v for v in row.groups() if not is_placeholder(v)]:
            session["tw_timer"] = values
    if row := lines.take(rf"Packets/session: {_NUM}(?:\s+{_TAGS})?"):
        session.update(**counters(packets_per_session=row[1]))
        if row["sgt"]:
            session["tags"] = [_tags(row)]


def _timer(lines: Lines, session: Session) -> None:
    timer = Timer()
    if row := lines.take(
        rf"bucket {_NUM} flags {_WORD} func {_NUM} idx {_NUM} wheel {_WORD}"
    ):
        timer.update(
            **counters(bucket=row[1], func=row[3], index=row[4]),
            **_text(flags=row[2], wheel=row[5]),
        )
    if status := lines.value(r"Timer (.+)"):
        timer["status"] = status
    if row := lines.take(
        rf"num buckets {_NUM} cur {_NUM} mask {_WORD} "
        rf"gran {_NUM} flag {_WORD} ticks {_NUM}"
    ):
        timer.update(
            **counters(num_buckets=row[1], current=row[2], gran=row[4], ticks=row[6]),
            **_text(mask=row[3], flag=row[5]),
        )
    if timer:
        session["timer"] = timer
    if row := lines.take(_TAGS):
        session.setdefault("tags", []).append(_tags(row))


def _flow(lines: Lines, session: Session) -> None:
    if row := lines.take(
        rf"FlowDB in2out {_WORD} alloc_epoch {_NUM} "
        rf"out2in {_WORD} alloc_epoch {_NUM} ppe tid {_NUM}"
    ):
        session.update(
            **_text(flowdb_in2out=row[1], flowdb_out2in=row[3]),
            **counters(
                in2out_alloc_epoch=row[2], out2in_alloc_epoch=row[4], ppe_tid=row[5]
            ),
        )
    if row := lines.take(
        rf"icmp_err_time {_NUM} utd_context_id {_NUM}, avc class stats {_WORD}, "
        rf"VPN id src {_NUM}, dst {_NUM}"
    ):
        session.update(
            **counters(
                icmp_err_time=row[1],
                utd_context_id=row[2],
                vpn_id_src=row[4],
                vpn_id_dst=row[5],
            ),
            **_text(avc_class_stats=row[3]),
        )


_COMMAND = (
    r"show platform hardware qfp (?P<instance>\w+) "
    r"feature firewall ucode scb a a a a a a a detail"
)


@register(
    OS.CISCO_IOSXE,
    _COMMAND,
    doc_template=(
        "show platform hardware qfp <instance> "
        "feature firewall ucode scb a a a a a a a detail"
    ),
)
class ShowQfpFirewallUcodeScbDetailParser(
    BaseParser[
        ShowQfpFirewallUcodeScbDetailResult,
        "ShowQfpFirewallUcodeScbDetailResultWithNulls",
    ]
):
    """Parse QFP firewall session control blocks."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpFirewallUcodeScbDetailResult:
        """Read QFP firewall session control blocks."""
        lines = Lines(output, _COMMAND)
        lines.take(
            r"\[s=session\s+i=imprecise channel c=control channel\s+"
            r"d=data channel u=utd inspect A/D=appfw action allow/deny\]"
        )
        sessions: dict[str, Session] = {}
        while lines.rows:
            row = lines.expect(_HEADER)
            session = _header(row)
            add(sessions, row[1], session, row[0])
            _control(lines, session)
            _state(lines, session)
            _windows(lines, session)
            _path(lines, session)
            _nat(lines, session)
            _packets(lines, session)
            _timer(lines, session)
            _flow(lines, session)
        if not sessions:
            raise ValueError("Missing firewall sessions")
        return {"sessions": sessions}
