"""Parse IOS-XE QFP firewall runtime output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._inspect import NUMBER, counters
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_firewall_runtime import (  # noqa: E501
        QfpFirewallRuntimeResultWithNulls,
    )

GlobalName = Annotated[str, SchemaDoc("Global word label, such as global2.")]
FlagName = Annotated[str, SchemaDoc("Decoded global flag name.")]
SegmentState = Annotated[str, SchemaDoc("TCP session termination state.")]
SessionType = Annotated[str, SchemaDoc("Session or SYN cookie limit heading.")]
CounterName = Annotated[str, SchemaDoc("Printed counter label.")]
ActionScope = Annotated[str, SchemaDoc("Scope preceding Action Block.")]
SegmentType = Annotated[str, SchemaDoc("TCP segment type with an exceed limit.")]


class GlobalWord(TypedDict):
    """Global word and decoded fields."""

    value: str
    ha_state: NotRequired[str]
    flags: NotRequired[dict[FlagName, str]]
    salt: NotRequired[int]
    global_simultaneous_packets_per_session_allowed: NotRequired[int]
    default_simultaneous_packets_per_session_allowed: NotRequired[int]


class SegmentLimit(TypedDict):
    """Segment limit and exceed count."""

    limit: NotRequired[int]
    exceeds: NotRequired[int]


class RstCounters(TypedDict, total=False):
    """RST segment control counts."""

    sent: int
    blocked: int


class SessionLimit(TypedDict, total=False):
    """Limits, current count, and aggressive aging settings."""

    max_limit: int
    current_count: int
    exceed: int
    aggr_age_high_watermark: int
    aggr_age_low_watermark: int
    times_enter_aggr_age: int
    aggr_age_period: str


class ActionBlock(TypedDict, total=False):
    """Action block flags and limits by session category."""

    l7_inspection_disable_flags: str
    limits: dict[SessionType, SessionLimit]
    domain_flags: str


class Table(TypedDict, total=False):
    """Runtime table address and size."""

    address: str
    size: int


class Vrf(TypedDict, total=False):
    """VRF ID, name hash, and family identifiers."""

    id: int
    vrf_namehash: str
    ipv4: int
    ipv6: int


class QfpFirewallRuntimeResult(TypedDict, total=False):
    """Global words, session controls, action blocks, tables, and VRFs."""

    globals: dict[GlobalName, GlobalWord]
    teardowns: int
    pam_cce: list[str]
    zone_pairs_with_policy: int
    high_priority_recycle_queue_address: str
    low_priority_recycle_queue_address: str
    lock_upgrades: int
    half_open_aggressive_aging: int
    segment_limits: dict[SegmentType, SegmentLimit]
    unknown_vrf_limit_exceeds: int
    syncookie_over_rate_count: int
    rst_segment_control: dict[SegmentState, RstCounters]
    nat_caching: dict[CounterName, int]
    l2_firewall: dict[CounterName, int]
    action_blocks: dict[ActionScope, ActionBlock]
    fw_persona_alert_rlimit: int
    backpressure: str
    invalid_rg_exceeds_max_rg: int
    invalid_ha_message_version: int
    rii_hash_table: Table
    vrf_action_table: Table
    avc_stats_table_index_out_of_range: int
    vrfs: dict[VrfName, Vrf]
    fw_persona: str
    vpn_zone_table: Table


def _global(lines: Lines, value: str) -> GlobalWord:
    word = GlobalWord(value=value)
    if state := lines.value(r"HA state\s+(.+)"):
        word["ha_state"] = state
    while row := lines.take(r"(.+?)\s+\((0x[\da-fA-F]+)\)"):
        add(word.setdefault("flags", {}), row[1], row[2], row[0])
    if (salt := lines.number(r"Salt\s+(.+)")) is not None:
        word["salt"] = salt
    suffix = r" number of simultaneous packet per session allowed\s+(.+)"
    if (limit := lines.number("Global" + suffix)) is not None:
        word["global_simultaneous_packets_per_session_allowed"] = limit
    if (limit := lines.number("Default" + suffix)) is not None:
        word["default_simultaneous_packets_per_session_allowed"] = limit
    return word


def _settings(lines: Lines, result: QfpFirewallRuntimeResult) -> None:
    if row := lines.take(rf"teardowns ({NUMBER}), pam_cce (\S+) (\S+)"):
        if row[1].isdecimal():
            result["teardowns"] = int(row[1])
        if words := [word for word in row.groups()[1:] if has_value(word)]:
            result["pam_cce"] = words
    if (count := lines.number(r"num zp with policy\s+(.+)")) is not None:
        result["zone_pairs_with_policy"] = count
    if addr := lines.value(r"High priority recycle queue address\s+(\S+)"):
        result["high_priority_recycle_queue_address"] = addr
    if addr := lines.value(r"Low priority recycle queue address\s+(\S+)"):
        result["low_priority_recycle_queue_address"] = addr
    if (count := lines.number(r"Lock upgrades\s+(.+)")) is not None:
        result["lock_upgrades"] = count
    if (count := lines.number(r"Half open aggressive aging:\s+(.+)")) is not None:
        result["half_open_aggressive_aging"] = count


def _thresholds(lines: Lines, result: QfpFirewallRuntimeResult) -> None:
    while row := lines.take(
        rf"Num of (\S+) exceeds limit\(({NUMBER})\):?\s+({NUMBER})"
    ):
        segment = SegmentLimit(**counters(limit=row[2], exceeds=row[3]))
        add(result.setdefault("segment_limits", {}), row[1], segment, row[0])
    if (count := lines.number(r"Unknown VRF limit exceeds\s+(.+)")) is not None:
        result["unknown_vrf_limit_exceeds"] = count
    if (count := lines.number(r"syncookie over rate cnt\s+(.+)")) is not None:
        result["syncookie_over_rate_count"] = count


def _controls(lines: Lines, result: QfpFirewallRuntimeResult) -> None:
    if lines.take("fw tcp session termination RST segment control:"):
        while row := lines.take(rf"(\S+):\s+RST sent ({NUMBER}), blocked ({NUMBER})"):
            rst = RstCounters(**counters(sent=row[2], blocked=row[3]))
            add(result.setdefault("rst_segment_control", {}), row[1], rst, row[0])
    if lines.take("NAT caching:"):
        result["nat_caching"] = lines.counts(
            r"(NAT registration|NAT unregistration|Too many nat sessions|"
            r"Can't register with NAT|Invalid nat session|No NAT session caching|"
            r"NAT cached session)\s+"
        )
    if lines.take("L2 Firewall:"):
        result["l2_firewall"] = lines.counts(
            r"(L2 unknown encap|L2 skip tcp pkt|Timer stop failed)\s+"
        )


def _limit(lines: Lines, current: str | None) -> SessionLimit:
    entry: dict[str, int | str] = {}
    if current is not None:
        entry.update(counters(current_count=current))
    else:
        row = lines.expect(
            rf"max limit: ({NUMBER}), current count: ({NUMBER}), exceed: ({NUMBER})"
        )
        entry.update(counters(max_limit=row[1], current_count=row[2], exceed=row[3]))
    if row := lines.take(
        rf"aggr-age high watermark: ({NUMBER}), low watermark: ({NUMBER})"
    ):
        entry.update(
            counters(aggr_age_high_watermark=row[1], aggr_age_low_watermark=row[2])
        )
    if row := lines.take(
        rf"num of times enter aggr-age: ({NUMBER}), aggr-age period: (.+)"
    ):
        entry.update(counters(times_enter_aggr_age=row[1]))
        if has_value(row[2]):
            entry["aggr_age_period"] = row[2]
    return cast(SessionLimit, entry)


def _block(lines: Lines) -> ActionBlock:
    block = ActionBlock()
    if flags := lines.value(r"L7 Inspection disable flags: (\S+)"):
        block["l7_inspection_disable_flags"] = flags
    limits: dict[str, SessionLimit] = {}
    if lines.take("Current count::"):
        row = lines.expect(rf"(Total Sessions)\s+({NUMBER})")
        limits[row[1]] = _limit(lines, row[2])
    while row := lines.take(r"(.+ (?:Sessions|SYN Cookie)):"):
        add(limits, row[1], _limit(lines, None), row[0])
    if limits:
        block["limits"] = limits
    if flags := lines.value(r"Domain flags: (\S+)"):
        block["domain_flags"] = flags
    return block


def _table(address: str, size: str) -> Table:
    table = Table(**counters(size=size))
    if has_value(address):
        table["address"] = address
    return table


def _tables(lines: Lines, result: QfpFirewallRuntimeResult) -> None:
    if row := lines.take(rf"FW persona alert_rlimit: ({NUMBER}), backpressure: (\S+)"):
        if row[1].isdecimal():
            result["fw_persona_alert_rlimit"] = int(row[1])
        if has_value(row[2]):
            result["backpressure"] = row[2]
    if (count := lines.number(r"Invalid RG \(exceeds max RG\): (.+)")) is not None:
        result["invalid_rg_exceeds_max_rg"] = count
    if (count := lines.number(r"Invalid HA message version: (.+)")) is not None:
        result["invalid_ha_message_version"] = count
    if row := lines.take(rf"RII Hash Table:\s+address (\S+)\s+size ({NUMBER})"):
        result["rii_hash_table"] = _table(row[1], row[2])
    if row := lines.take(rf"VRF Action Table Addr (\S+), Size ({NUMBER})"):
        result["vrf_action_table"] = _table(row[1], row[2])
    if (count := lines.number(r"AVC stats table index out-of-range (.+)")) is not None:
        result["avc_stats_table_index_out_of_range"] = count


def _vrfs(lines: Lines, result: QfpFirewallRuntimeResult) -> None:
    if lines.take("VRF ID-Name Table:"):
        while row := lines.take(rf"VRF:\(id=({NUMBER}):name=(.+)\)"):
            vrf = Vrf(**counters(id=row[1]))
            if info := lines.take(
                rf"vrf_namehash (\S+) ipv4 ({NUMBER}), ipv6 ({NUMBER})"
            ):
                vrf.update(Vrf(**counters(ipv4=info[2], ipv6=info[3])))
                if has_value(info[1]):
                    vrf["vrf_namehash"] = info[1]
            add(result.setdefault("vrfs", {}), row[2], vrf, row[0])
    if row := lines.take(
        rf"fw_persona: (\S+) vpn zone table address: (\S+), size ({NUMBER})"
    ):
        if has_value(row[1]):
            result["fw_persona"] = row[1]
        result["vpn_zone_table"] = _table(row[2], row[3])


@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature firewall runtime")
class ShowQfpFirewallRuntimeParser(
    BaseParser[QfpFirewallRuntimeResult, "QfpFirewallRuntimeResultWithNulls"]
):
    """Parse QFP firewall runtime output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> QfpFirewallRuntimeResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        result = QfpFirewallRuntimeResult()
        while row := lines.take(r"(global\d*) (0x[\da-fA-F]+):"):
            add(
                result.setdefault("globals", {}), row[1], _global(lines, row[2]), row[0]
            )
        _settings(lines, result)
        _thresholds(lines, result)
        _controls(lines, result)
        while row := lines.take(r"(.+) Action Block:"):
            add(result.setdefault("action_blocks", {}), row[1], _block(lines), row[0])
        _tables(lines, result)
        _vrfs(lines, result)
        lines.finish()
        if not result:
            raise ValueError("Missing firewall runtime data")
        return result
