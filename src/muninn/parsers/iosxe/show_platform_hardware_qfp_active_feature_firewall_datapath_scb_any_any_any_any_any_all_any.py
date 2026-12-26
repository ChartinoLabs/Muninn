"""Parse IOS-XE QFP firewall session control blocks."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._inspect import NUMBER, counters
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_firewall_datapath_scb_any_any_any_any_any_all_any import (  # noqa: E501
        QfpFirewallDatapathScbResultWithNulls,
    )

SessionId = Annotated[str, SchemaDoc("Hexadecimal firewall session ID.")]


class Domain(TypedDict, total=False):
    """Domain and tag data printed with the timer and optional wheel dump."""

    domain_ab1: str
    l4_per_filter_stats: str
    avc_class_id: str
    sgt: int
    dgt: int


class TimerWheel(TypedDict, total=False):
    """Timer wheel details."""

    bucket: int
    flags: str
    func: int
    idx: int
    wheel: str
    timer: str
    num_buckets: int
    current: int
    mask: str
    gran: int
    flag: str
    ticks: int


class Traffic(TypedDict, total=False):
    """One octet and packet count pair, in printed order."""

    octets: int
    packets: int


class ScbDetails(TypedDict, total=False):
    """Session control block fields. Paired counters retain CLI order."""

    pscb: str
    key1_flags: str
    bucket: int
    prev: str
    next: str
    fw_flags: list[str]
    resource_flag: str
    root_protocol: str
    protocol_flags: list[str]
    protocol_state: str
    session_flags: list[str]
    icmp_error_count: int
    unreachable_arrived: str
    state: str
    nxt_timeout: int
    refcnt: int
    nbar_verdict_count: int
    ha_nak_count: int
    rg: int
    hostdb: str
    l7: str
    stats: str
    child: str
    traffic: list[Traffic]
    cl6_word_1: str
    icmp_seq: int
    proto: str
    l7_ooo_drop: str
    l7_prot: str
    l7_protocol_name: str
    root_scb: str
    act_blk: str
    ingress_interface: str
    ingress_interface_id: int
    egress_interface: str
    egress_interface_id: int
    current_time: int
    create_tstamp: int
    last_access: int
    now_csec_left: int
    nat_out_local_addr: str
    nat_out_local_port: int
    nat_in_global_addr: str
    nat_in_global_port: int
    ip6_addr1: str
    ip6_addr2: str
    key_ip4_addr1: str
    key_ip4_port1: int
    key_ip4_addr2: str
    key_ip4_port2: int
    syncookie_fixup: str
    halfopen_linkage: list[str]
    cxsc_cft_fid: str
    tw_timer: list[str]
    domains: list[Domain]
    timer_wheel: TimerWheel
    nat_handles: list[str]
    flowdb_in2out: str
    in2out_alloc_epoch: int
    flowdb_out2in: str
    out2in_alloc_epoch: int
    ppe_tid: int
    icmp_err_time: int
    utd_context_id: int
    classification_epoch_scb: str
    classification_epoch_actblk: str
    action_block_epoch: str
    avc_class_stats: str
    source_vpn_id: int
    dest_vpn_id: int
    zone_pair: str
    class_name: str


class Session(TypedDict, total=False):
    """Firewall session endpoints, application, flags, and optional SCB dump."""

    parent_session_id: str
    source_ip: str
    source_port: int
    dest_ip: str
    dest_port: int
    protocol: int | str
    source_vrf: str
    source_vrf_id: int
    dest_vrf: str
    dest_vrf_id: int
    application_id: str
    application: str
    flags: str
    channel_value: Annotated[
        int, SchemaDoc("Unlabeled number after the channel flags.")
    ]
    details: ScbDetails


class QfpFirewallDatapathScbResult(TypedDict):
    """Firewall sessions by ID."""

    sessions: dict[SessionId, Session]


_HEADER = (
    rf"(\+-)?Session ID:\s*(0x[\da-fA-F]+) (\S+) ({NUMBER}) (\S+) ({NUMBER})"
    r" proto (\S+) "
    rf"\((?:([^:]+):)?({NUMBER}):(?:([^:]+):)?({NUMBER})\) "
    rf"\(([^:]+):([^)]+)\)\s+\[([^\]]+)\](?:\s+({NUMBER}))?"
)


def _reported(**fields: str | None) -> dict[str, str]:
    return {k: v for k, v in fields.items() if v and has_value(v)}


def _session(row: re.Match[str]) -> Session:
    fields = _reported(
        source_ip=row[3],
        dest_ip=row[5],
        source_vrf=row[8],
        dest_vrf=row[10],
        application_id=row[12],
        application=row[13],
        flags=row[14],
    )
    values = counters(
        source_port=row[4],
        dest_port=row[6],
        source_vrf_id=row[9],
        dest_vrf_id=row[11],
        channel_value=row[15] or "",
    )
    session = cast(Session, {**fields, **values})
    if has_value(row[7]):
        session["protocol"] = int(row[7]) if row[7].isdecimal() else row[7]
    return session


_DOMAIN = (
    r"domain_ab1 (\S+) l4 per filter stats (\S+)"
    rf" avc class id (\S+) SGT: ({NUMBER}) DGT: ({NUMBER})"
)


def _domain(row: re.Match[str]) -> Domain:
    fields = _reported(
        domain_ab1=row[1], l4_per_filter_stats=row[2], avc_class_id=row[3]
    )
    return {**fields, **counters(sgt=row[4], dgt=row[5])}


def _wheel(lines: Lines, row: re.Match[str]) -> TimerWheel:
    fields = _reported(flags=row[2], wheel=row[5], timer=lines.value(r"Timer (.+)"))
    values = counters(bucket=row[1], func=row[3], idx=row[4])
    if counts := lines.take(
        rf"num buckets ({NUMBER}) cur ({NUMBER}) mask (\S+) "
        rf"gran ({NUMBER}) flag (\S+) ticks ({NUMBER})"
    ):
        fields.update(_reported(mask=counts[3], flag=counts[5]))
        values.update(
            counters(
                num_buckets=counts[1],
                current=counts[2],
                gran=counts[4],
                ticks=counts[6],
            )
        )
    return {**fields, **values}


# Some releases wrap fw_flags and VPN id onto separate lines.
_FLAGS = r"fw_flags: (?P<fw_flags>\S+ \S+),"
_VPN = rf"VPN id src (?P<source_vpn_id>{NUMBER}), dst (?P<dest_vpn_id>{NUMBER})"
_FIELDS = (
    r"pscb : (?P<pscb>\S+), key1_flags: (?P<key1_flags>\S+)",
    rf"bucket : (?P<bucket>{NUMBER}), prev (?P<prev>\S+), next (?P<next>\S+)"
    rf"(?: {_FLAGS})?",
    _FLAGS,
    r"(?P<resource_flag>VRF\S+)",
    r"Root Protocol-(?P<root_protocol>\S+) (?:(?P<protocol_flags>.+?) )?"
    r"Proto-State:(?P<protocol_state>\S+)(?: (?P<session_flags>.+))?",
    rf"icmp_error count (?P<icmp_error_count>{NUMBER})"
    r" ureachable arrived: (?P<unreachable_arrived>\S+)",
    rf"scb state: (?P<state>[^,]+), nxt_timeout: (?P<nxt_timeout>{NUMBER}), "
    rf"refcnt: (?P<refcnt>{NUMBER})"
    rf"(?: NBAR verdict count (?P<nbar_verdict_count>{NUMBER}))?",
    rf"ha nak cnt: (?P<ha_nak_count>{NUMBER}), rg: (?P<rg>{NUMBER})",
    r"hostdb: (?P<hostdb>\S+), L7: (?P<l7>\S+),"
    r" stats: (?P<stats>\S+), child: (?P<child>\S+)",
    rf"(?:icmp seq: (?P<icmp_seq>{NUMBER})|cl6 word 1: (?P<cl6_word_1>\S+)) "
    r"proto: (?P<proto>[^: ]+): l7 ooo drop (?P<l7_ooo_drop>\S+)"
    r"(?: l7_prot (?P<l7_prot>\S+) - (?P<l7_protocol_name>.+))?",
    r"root scb: (?P<root_scb>\S+) act_blk: (?P<act_blk>\S+)",
    r"ingress/egress intf: (?P<ingress_interface>\S+)"
    rf" \((?P<ingress_interface_id>{NUMBER})\), "
    rf"(?P<egress_interface>\S+) \((?P<egress_interface_id>{NUMBER})\)",
    rf"current time (?P<current_time>{NUMBER}) "
    rf"create tstamp: (?P<create_tstamp>{NUMBER}) "
    rf"last access: (?P<last_access>{NUMBER})"
    rf"(?: now (?P<now_csec_left>{NUMBER}) csec left)?",
    r"nat_out_local_addr:port: (?P<nat_out_local_addr>\S+):"
    rf"(?P<nat_out_local_port>{NUMBER})",
    r"nat_in_global_addr:port: (?P<nat_in_global_addr>\S+):"
    rf"(?P<nat_in_global_port>{NUMBER})",
    r"ip6: addr1 (?P<ip6_addr1>\S+) addr2 (?P<ip6_addr2>\S+)",
    rf"key ip4: addr1 (?P<key_ip4_addr1>\S+):(?P<key_ip4_port1>{NUMBER}) "
    rf"addr2 (?P<key_ip4_addr2>\S+):(?P<key_ip4_port2>{NUMBER})",
    r"syncookie fixup: (?P<syncookie_fixup>\S+),"
    r" halfopen linkage: (?P<halfopen_linkage>\S+ \S+)",
    r"cxsc_cft_fid: (?P<cxsc_cft_fid>\S+)",
    r"tw timer: (?P<tw_timer>\S+ \S+ \S+ \S+)",
    r"NAT handles (?P<nat_handles>\S+ \S+)",
    r"FlowDB in2out (?P<flowdb_in2out>\S+) "
    rf"alloc_epoch (?P<in2out_alloc_epoch>{NUMBER}) "
    r"out2in (?P<flowdb_out2in>\S+) "
    rf"alloc_epoch (?P<out2in_alloc_epoch>{NUMBER})"
    rf" ppe tid (?P<ppe_tid>{NUMBER})",
    rf"icmp_err_time (?P<icmp_err_time>{NUMBER}) "
    rf"utd_context_id (?P<utd_context_id>{NUMBER}), "
    r"(?:classification epoch scb: (?P<classification_epoch_scb>\S+)"
    r" actblk :(?P<classification_epoch_actblk>\S+)"
    r"|action block epoch (?P<action_block_epoch>\S+))"
    r" avc class stats (?P<avc_class_stats>[^, ]+)"
    rf"(?:, {_VPN})?",
    _VPN,
    r"zone pair (?P<zone_pair>\S+) class (?P<class_name>\S+)",
)


def _value(key: str, text: str) -> int | str | list[str]:
    kind = ScbDetails.__annotations__[key]
    if kind is int:
        return int(text)
    if kind == list[str]:
        return [item for item in text.split() if has_value(item)]
    if key.endswith("_interface"):
        return canonical_interface_name(text, os=OS.CISCO_IOSXE)
    return text


def _details(lines: Lines) -> ScbDetails:
    fields: dict[str, object] = {}
    domains: list[Domain] = []
    while lines.rows and not re.fullmatch(_HEADER, lines.next_line):
        if row := lines.take(
            rf"bucket ({NUMBER}) flags (\S+) func ({NUMBER}) idx ({NUMBER}) wheel (\S+)"
        ):
            add(fields, "timer_wheel", _wheel(lines, row), row[0])
        elif row := lines.take(_DOMAIN):
            domains.append(_domain(row))
        elif row := lines.take(
            rf"octets: ({NUMBER}) packets: ({NUMBER}) "
            rf"octets: ({NUMBER}) packets: ({NUMBER})"
        ):
            traffic = [
                Traffic(**counters(octets=row[1], packets=row[2])),
                Traffic(**counters(octets=row[3], packets=row[4])),
            ]
            add(fields, "traffic", traffic, row[0])
        else:
            _read_fields(lines, fields)
    if domains:
        fields["domains"] = domains
    return cast(ScbDetails, fields)


def _read_fields(lines: Lines, fields: dict[str, object]) -> None:
    for pattern in _FIELDS:
        if match := lines.take(pattern):
            for key, text in match.groupdict().items():
                if text and has_value(text):
                    add(fields, key, _value(key, text), match[0])
            return
    raise ValueError(f"Unexpected SCB detail: {lines.next_line}")


_COMMAND = (
    "show platform hardware qfp active feature firewall datapath scb "
    "any any any any any all any"
)


@register(OS.CISCO_IOSXE, _COMMAND + " detail")
@register(OS.CISCO_IOSXE, _COMMAND)
class ShowQfpFirewallDatapathScbParser(
    BaseParser[QfpFirewallDatapathScbResult, "QfpFirewallDatapathScbResultWithNulls"]
):
    """Parse QFP firewall session control blocks."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> QfpFirewallDatapathScbResult:
        """Read the CLI output."""
        # Some transcripts have a single capture label before the command echo.
        output = re.sub(
            r"^ShowPlatformHardwareQfpActiveFeatureFirewallDropClear\s*\n"
            r"(?=(?:[\w.-]+[#>]\s*)?show platform hardware qfp )",
            "",
            output,
        )
        body = command_body(output, rf"{_COMMAND}(?: detail)?")
        body = re.sub(r"(ingress/egress intf:[^\n]+,)\s*\n\s*", r"\1 ", body)
        lines = Lines("\n".join(" ".join(row.split()) for row in body.splitlines()))
        lines.expect(r"\[s=session .+\]")
        sessions: dict[str, Session] = {}
        parent = None
        while lines.rows:
            row = lines.expect(_HEADER)
            session = _session(row)
            if row[1]:
                if parent is None:
                    raise ValueError(f"Child without parent: {row[0]}")
                session["parent_session_id"] = parent
            else:
                parent = row[2]
            if details := _details(lines):
                session["details"] = details
            add(sessions, row[2], session, row[0])
        if not sessions:
            raise ValueError("Missing firewall sessions")
        return {"sessions": sessions}
