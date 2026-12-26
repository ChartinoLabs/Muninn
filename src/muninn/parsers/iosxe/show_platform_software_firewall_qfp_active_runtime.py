"""Parse IOS-XE QFP firewall runtime information."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._fields import CELL, add, cli_lines, is_placeholder, number_fields
from ._security import NUMBER, PLACEHOLDER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_firewall_qfp_active_runtime import (
        ShowFirewallQfpActiveRuntimeResultWithNulls,
    )


Flag = Annotated[str, SchemaDoc("Firewall flag label.")]
State = Annotated[str, SchemaDoc("TCP session termination state.")]
Counter = Annotated[str, SchemaDoc("Firewall counter label.")]
Category = Annotated[str, SchemaDoc("Session or cookie category in an action block.")]
VpnId = Annotated[str, SchemaDoc("VPN ID.")]


class RstCounts(TypedDict, total=False):
    """TCP termination counters."""

    rst_sent: int
    blocked: int


class SessionLimits(TypedDict, total=False):
    """Session count, limits, and aggressive aging settings."""

    max_limit: int
    current_count: int
    exceed: int
    high_watermark: int
    low_watermark: int
    times_enter_aggr_age: int
    aggr_age_period: str


class ActionBlock(TypedDict):
    """Action block flags and limits."""

    l7_inspection_disable_flags: NotRequired[str]
    limits: dict[Category, SessionLimits]
    domain_flags: NotRequired[str]


class Vrf(TypedDict):
    """VRF table entry."""

    id: NotRequired[int]
    name_hash: NotRequired[str]
    ipv4: NotRequired[int]
    ipv6: NotRequired[int]


class Table(TypedDict):
    """Table location and size."""

    address: NotRequired[str]
    size: NotRequired[int]


class ShowFirewallQfpActiveRuntimeResult(TypedDict):
    """Global settings, counters, action blocks, and VRF and VPN tables."""

    global_flags: NotRequired[str]
    ha_state: NotRequired[str]
    flags: NotRequired[dict[Flag, str]]
    global2_flags: NotRequired[str]
    salt: NotRequired[int]
    global_simultaneous_packets_per_session: NotRequired[int]
    default_simultaneous_packets_per_session: NotRequired[int]
    global3_flags: NotRequired[str]
    flags3: NotRequired[dict[Flag, str]]
    teardowns: NotRequired[int]
    pam_cce: NotRequired[str]
    zone_pairs_with_policy: NotRequired[int]
    high_priority_recycle_queue_address: NotRequired[str]
    low_priority_recycle_queue_address: NotRequired[str]
    lock_upgrades: NotRequired[int]
    half_open_aggressive_aging: NotRequired[int]
    ack_limit: NotRequired[int]
    ack_exceeds_limit: NotRequired[int]
    rst_limit: NotRequired[int]
    rst_exceeds_limit: NotRequired[int]
    unknown_vrf_limit_exceeds: NotRequired[int]
    syncookie_over_rate_count: NotRequired[int]
    tcp_session_termination: NotRequired[dict[State, RstCounts]]
    nat_caching: NotRequired[dict[Counter, int]]
    l2_firewall: NotRequired[dict[Counter, int]]
    vrf_global_action_block: NotRequired[ActionBlock]
    box_action_block: NotRequired[ActionBlock]
    persona_alert_rlimit: NotRequired[int]
    backpressure: NotRequired[str]
    invalid_rg: NotRequired[int]
    invalid_ha_message_version: NotRequired[int]
    rii_hash_table: NotRequired[Table]
    vrf_action_table: NotRequired[Table]
    avc_stats_table_index_out_of_range: NotRequired[int]
    vrfs: NotRequired[dict[VrfName, Vrf]]
    w_persona: NotRequired[str]
    vpn_zone_table: NotRequired[Table]
    vpn_to_zone: NotRequired[dict[VpnId, int]]


def _flags(lines: Lines) -> dict[str, str]:
    flags: dict[str, str] = {}
    while row := lines.take(rf"(.+?)\s+\((0x[\da-fA-F]+|{PLACEHOLDER})\)"):
        add(flags, row[1], row[2], row[0])
    return {k: v for k, v in flags.items() if has_value(v)}


def _global(lines: Lines, fields: dict[str, object]) -> None:
    mask = lines.expect(rf"global ({CELL}):")[1]
    if not is_placeholder(mask):
        fields["global_flags"] = mask
    if state := lines.value("HA state (.+)"):
        fields["ha_state"] = state
    if flags := _flags(lines):
        fields["flags"] = flags
    if value := lines.value(r"global2 (.+):"):
        fields["global2_flags"] = value
    if (salt := lines.number("Salt (.+)")) is not None:
        fields["salt"] = salt
    for label in ("Global", "Default"):
        if (
            value := lines.number(
                label + " number of simultaneous packet per session allowed (.+)"
            )
        ) is not None:
            fields[f"{label.lower()}_simultaneous_packets_per_session"] = value


def _global3(lines: Lines, fields: dict[str, object]) -> None:
    if row := lines.take(rf"global3 ({CELL}):"):
        if not is_placeholder(row[1]):
            fields["global3_flags"] = row[1]
        if flags := _flags(lines):
            fields["flags3"] = flags
    if row := lines.take(rf"teardowns {NUMBER}, pam_cce (.+)"):
        if row[1]:
            fields["teardowns"] = int(row[1])
        if not is_placeholder(row[2]):
            fields["pam_cce"] = row[2]


def _queues(lines: Lines, fields: dict[str, object]) -> None:
    if (value := lines.number("num zp with policy (.+)")) is not None:
        fields["zone_pairs_with_policy"] = value
    for priority in ("High", "Low"):
        if address := lines.value(priority + r" priority recycle queue address (.+)"):
            fields[f"{priority.lower()}_priority_recycle_queue_address"] = address
    if (value := lines.number("Lock upgrades (.+)")) is not None:
        fields["lock_upgrades"] = value
    if (value := lines.number("Half open aggressive aging: (.+)")) is not None:
        fields["half_open_aggressive_aging"] = value
    _exceeds(lines, fields)


def _exceeds(lines: Lines, fields: dict[str, object]) -> None:
    for flag in ("ACK", "RST"):
        if row := lines.take(rf"Num of {flag} exceeds limit\({NUMBER}\):? {NUMBER}"):
            fields.update(
                number_fields(
                    row, f"{flag.lower()}_limit", f"{flag.lower()}_exceeds_limit"
                )
            )
    if (value := lines.number("Unknown VRF limit exceeds (.+)")) is not None:
        fields["unknown_vrf_limit_exceeds"] = value
    if (value := lines.number("syncookie over rate cnt (.+)")) is not None:
        fields["syncookie_over_rate_count"] = value


def _counters(lines: Lines) -> dict[str, int]:
    counters: dict[str, str | None] = {}
    while row := lines.take(
        rf"(?!AVC stats table index out-of-range )([^:]+?)\s+{NUMBER}"
    ):
        add(counters, row[1], row[2], row[0])
    return {k: int(v) for k, v in counters.items() if v}


def _statistics(lines: Lines, fields: dict[str, object]) -> None:
    if lines.take("fw tcp session termination RST segment control:"):
        states: dict[str, RstCounts] = {}
        while row := lines.take(rf"([^:]+): RST sent {NUMBER}, blocked {NUMBER}"):
            counts = RstCounts()
            if row[2]:
                counts["rst_sent"] = int(row[2])
            if row[3]:
                counts["blocked"] = int(row[3])
            add(states, row[1], counts, row[0])
        if states:
            fields["tcp_session_termination"] = states
    if lines.take("NAT caching:"):
        fields["nat_caching"] = _counters(lines)
    if lines.take("L2 Firewall:"):
        fields["l2_firewall"] = _counters(lines)


def _aging(lines: Lines, entry: SessionLimits) -> None:
    if row := lines.take(
        rf"aggr-age high watermark: {NUMBER}, low watermark: {NUMBER}"
    ):
        if row[1]:
            entry["high_watermark"] = int(row[1])
        if row[2]:
            entry["low_watermark"] = int(row[2])
    if row := lines.take(
        rf"num of times enter aggr-age: {NUMBER}, aggr-age period: (.+)"
    ):
        if row[1]:
            entry["times_enter_aggr_age"] = int(row[1])
        if not is_placeholder(row[2]):
            entry["aggr_age_period"] = row[2]


def _action(lines: Lines) -> ActionBlock:
    limits: dict[str, SessionLimits] = {}
    block = ActionBlock(limits=limits)
    if flags := lines.value(r"L7 Inspection disable flags: (.+)"):
        block["l7_inspection_disable_flags"] = flags
    if lines.take("Current count::"):
        current = lines.expect(rf"Total Sessions {NUMBER}")
        entry = SessionLimits()
        if current[1]:
            entry["current_count"] = int(current[1])
        _aging(lines, entry)
        limits["Total Sessions"] = entry
    # Leave section headings for the caller when the domain flags are absent.
    headings = {"VRF Global Action Block:", "Box Action Block:", "VRF ID-Name Table:"}
    while lines.next_line not in headings and (label := lines.take(r"([^:]+):")):
        row = lines.expect(
            rf"max limit: {NUMBER}, current count: {NUMBER}, exceed: {NUMBER}"
        )
        entry = cast(
            SessionLimits, number_fields(row, "max_limit", "current_count", "exceed")
        )
        _aging(lines, entry)
        add(limits, label[1], entry, label[0])
    if domain := lines.value(r"Domain flags: (.+)"):
        block["domain_flags"] = domain
    return block


def _table(address: str, size: str | None) -> Table:
    table = Table()
    if not is_placeholder(address):
        table["address"] = address
    if size:
        table["size"] = int(size)
    return table


def _tables(lines: Lines, fields: dict[str, object]) -> None:
    if row := lines.take(rf"FW persona alert_rlimit: {NUMBER}, backpressure: (.+)"):
        if row[1]:
            fields["persona_alert_rlimit"] = int(row[1])
        if not is_placeholder(row[2]):
            fields["backpressure"] = row[2]
    if (count := lines.number(r"Invalid RG \(exceeds max RG\): (.+)")) is not None:
        fields["invalid_rg"] = count
    if (count := lines.number("Invalid HA message version: (.+)")) is not None:
        fields["invalid_ha_message_version"] = count
    if rii := lines.take(rf"RII Hash Table: address ({CELL}) size {NUMBER}"):
        fields["rii_hash_table"] = _table(rii[1], rii[2])
    if action := lines.take(rf"VRF Action Table Addr ({CELL}), Size {NUMBER}"):
        fields["vrf_action_table"] = _table(action[1], action[2])
    if (count := lines.number("AVC stats table index out-of-range (.+)")) is not None:
        fields["avc_stats_table_index_out_of_range"] = count


def _vrf(lines: Lines, vrf_id: str | None) -> Vrf:
    entry = Vrf()
    if vrf_id:
        entry["id"] = int(vrf_id)
    if row := lines.take(rf"vrf_namehash ({CELL}) ipv4 {NUMBER}, ipv6 {NUMBER}"):
        if not is_placeholder(row[1]):
            entry["name_hash"] = row[1]
        if row[2]:
            entry["ipv4"] = int(row[2])
        if row[3]:
            entry["ipv6"] = int(row[3])
    return entry


def _mappings(lines: Lines, fields: dict[str, object]) -> None:
    if lines.take("VRF ID-Name Table:"):
        vrfs: dict[str, Vrf] = {}
        while vrf := lines.take(rf"VRF:\(id={NUMBER}:name=(.+)\)"):
            add(vrfs, vrf[2], _vrf(lines, vrf[1]), vrf[0])
        fields["vrfs"] = vrfs
    if row := lines.take(
        rf"w_persona: ({CELL}) vpn zone table address: ({CELL}), size {NUMBER}"
    ):
        if not is_placeholder(row[1]):
            fields["w_persona"] = row[1]
        fields["vpn_zone_table"] = _table(row[2], row[3])
    if lines.take("VPN to Zone mappings"):
        zones: dict[str, str | None] = {}
        while lines.rows:
            row = lines.expect(rf"vpn: (\d+) zone: {NUMBER}")
            add(zones, row[1], row[2], row[0])
        fields["vpn_to_zone"] = {k: int(v) for k, v in zones.items() if v}


@register(OS.CISCO_IOSXE, "show platform software firewall qfp active runtime")
class ShowFirewallQfpActiveRuntimeParser(
    BaseParser[
        ShowFirewallQfpActiveRuntimeResult,
        "ShowFirewallQfpActiveRuntimeResultWithNulls",
    ]
):
    """Parse QFP firewall runtime information."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFirewallQfpActiveRuntimeResult:
        """Read QFP firewall runtime information."""
        lines = Lines.from_rows(cli_lines(output))
        fields: dict[str, object] = {}
        _global(lines, fields)
        _global3(lines, fields)
        _queues(lines, fields)
        _statistics(lines, fields)
        if lines.take("VRF Global Action Block:"):
            fields["vrf_global_action_block"] = _action(lines)
        if lines.take("Box Action Block:"):
            fields["box_action_block"] = _action(lines)
        _tables(lines, fields)
        _mappings(lines, fields)
        lines.finish()
        if not fields:
            raise ValueError("Missing firewall runtime data")
        return cast(ShowFirewallQfpActiveRuntimeResult, fields)
