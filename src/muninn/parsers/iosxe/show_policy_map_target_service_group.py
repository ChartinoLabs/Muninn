"""Parse IOS-XE show policy-map target service-group output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._inspect import NUMBER, counters, join_class_headers
from muninn.parsers.iosxe._policy_map_stats import (
    CLASS_HEADER,
    ClassName,
    ClassStats,
    read_stats,
)
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_map_target_service_group import (
        ShowPolicyMapTargetServiceGroupResultWithNulls,
    )

ServiceGroup = Annotated[str, SchemaDoc("Service group number.")]
Direction = Annotated[str, SchemaDoc("Service policy direction.")]


class CpuLoad(TypedDict, total=False):
    """Reported CPU load percentages."""

    five_seconds_percent: int
    five_seconds_interrupt_percent: int
    one_minute_percent: int
    five_minutes_percent: int


class PoliceCounters(TypedDict):
    """Policing counters and action for one outcome."""

    packets: NotRequired[int]
    bytes: NotRequired[int]
    action: NotRequired[str]
    bps: NotRequired[int]


class Police(TypedDict):
    """Policer configuration and outcomes."""

    cir_bps: NotRequired[int]
    bc_bytes: NotRequired[int]
    conformed: NotRequired[PoliceCounters]
    exceeded: NotRequired[PoliceCounters]


class Queueing(TypedDict, total=False):
    """Queue limits, counters, and bandwidth allocation."""

    queue_limit_packets: int
    queue_depth: int
    total_drops: int
    no_buffer_drops: int
    pkts_output: int
    bytes_output: int
    bandwidth_remaining_ratio: int


class ClassMap(ClassStats):
    """Service group class statistics and actions."""

    police: NotRequired[Police]
    queueing: NotRequired[Queueing]


class Policy(TypedDict):
    """Policy applied in one direction on a service group."""

    name: str
    counters_last_updated_ago: NotRequired[str]
    classes: NotRequired[dict[ClassName, ClassMap]]


class ShowPolicyMapTargetServiceGroupResult(TypedDict):
    """Interface policies by service group and direction."""

    load: NotRequired[CpuLoad]
    time_source: NotRequired[str]
    time: NotRequired[str]
    interfaces: dict[InterfaceName, dict[ServiceGroup, dict[Direction, Policy]]]


def _outcome(lines: Lines, row: re.Match[str]) -> PoliceCounters:
    outcome = PoliceCounters(**counters(packets=row[1], bytes=row[2]))
    if action := lines.value(r"(not set|[^\s:]+)"):
        outcome["action"] = action
    return outcome


def _police(lines: Lines) -> Police:
    police = Police()
    if config := lines.take(rf"cir ({NUMBER}) bps, bc ({NUMBER}) bytes"):
        police.update(**counters(cir_bps=config[1], bc_bytes=config[2]))
    counts = rf" ({NUMBER}) packets, ({NUMBER}) bytes; actions:"
    if row := lines.take("conformed" + counts):
        police["conformed"] = _outcome(lines, row)
    if row := lines.take("exceeded" + counts):
        police["exceeded"] = _outcome(lines, row)
    if rates := lines.take(rf"conformed ({NUMBER}) bps, exceed(?:ed)? ({NUMBER}) bps"):
        if rates[1].isdecimal():
            police.setdefault("conformed", {})["bps"] = int(rates[1])
        if rates[2].isdecimal():
            police.setdefault("exceeded", {})["bps"] = int(rates[2])
    return police


def _queueing(lines: Lines) -> Queueing:
    queue = Queueing()
    if (limit := lines.number(r"queue limit (.+) packets")) is not None:
        queue["queue_limit_packets"] = limit
    if drops := lines.take(
        rf"\(queue depth/total drops/no-buffer drops\) ({NUMBER})/({NUMBER})/({NUMBER})"
    ):
        queue.update(
            **counters(
                queue_depth=drops[1], total_drops=drops[2], no_buffer_drops=drops[3]
            )
        )
    if sent := lines.take(rf"\(pkts output/bytes output\) ({NUMBER})/({NUMBER})"):
        queue.update(**counters(pkts_output=sent[1], bytes_output=sent[2]))
    if (ratio := lines.number(r"bandwidth remaining ratio (.+)")) is not None:
        queue["bandwidth_remaining_ratio"] = ratio
    return queue


def _policy(lines: Lines, name: str) -> Policy:
    policy = Policy(name=name)
    if updated := lines.value(r"Counters last updated (\S+) ago"):
        policy["counters_last_updated_ago"] = updated
    while header := lines.take(CLASS_HEADER):
        entry = ClassMap(match_type=header[2])
        read_stats(lines, entry)
        if lines.take("police:"):
            entry["police"] = _police(lines)
        if lines.take("Queueing"):
            entry["queueing"] = _queueing(lines)
        add(policy.setdefault("classes", {}), header[1], entry, header[0])
    return policy


def _preamble(lines: Lines, result: ShowPolicyMapTargetServiceGroupResult) -> None:
    if row := lines.take(
        rf"Load for five secs:\s*({NUMBER})%/({NUMBER})%;\s*"
        rf"one minute:\s*({NUMBER})%;\s*five minutes:\s*({NUMBER})%"
    ):
        result["load"] = CpuLoad(
            **counters(
                five_seconds_percent=row[1],
                five_seconds_interrupt_percent=row[2],
                one_minute_percent=row[3],
                five_minutes_percent=row[4],
            )
        )
    if clock := lines.take(r"Time source is (\S+), (.+)"):
        result["time_source"] = clock[1]
        result["time"] = clock[2]


@register(
    OS.CISCO_IOSXE,
    r"show policy-map target service-group (?P<number>\d+)",
    doc_template="show policy-map target service-group <number>",
)
class ShowPolicyMapTargetServiceGroupParser(
    BaseParser[
        ShowPolicyMapTargetServiceGroupResult,
        "ShowPolicyMapTargetServiceGroupResultWithNulls",
    ]
):
    """Parse show policy-map target service-group output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.QOS, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPolicyMapTargetServiceGroupResult:
        """Read the reported policy-map target service-group data."""
        lines = Lines(
            join_class_headers(
                command_body(output, r"show policy-map target service-group \d+")
            )
        )
        result = ShowPolicyMapTargetServiceGroupResult(interfaces={})
        _preamble(lines, result)
        while lines.rows:
            target = lines.expect(rf"({INTERFACE_NAME}): Service Group (\d+)")
            interface = canonical_interface_name(target[1], os=OS.CISCO_IOSXE)
            groups = result["interfaces"].setdefault(interface, {})
            if target[2] in groups and not lines.next_line.startswith(
                "Service-policy "
            ):
                raise ValueError(f"Duplicate group: {target[0]}")
            policies = groups.setdefault(target[2], {})
            while header := lines.take(r"Service-policy (\S+): (\S+)"):
                add(policies, header[1], _policy(lines, header[2]), header[0])
        if not result["interfaces"]:
            raise ValueError("Missing service group")
        return result
