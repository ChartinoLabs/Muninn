"""Parse OneAccess OneOS 'show policy-interface output' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    PAIR,
    blocks,
    cells,
    insert,
    port,
    present,
    read_fields,
    require,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_policy_interface_output import (
        ShowPolicyInterfaceOutputResultWithNulls,
    )

Dscp = Annotated[str, SchemaDoc("DSCP value.")]
ClassName = Annotated[str, SchemaDoc("Traffic class name.")]
PolicyName = Annotated[str, SchemaDoc("Service policy name.")]


class Drop(TypedDict):
    """DSCP random early detection statistics."""

    random_drop_packets: NotRequired[int]
    tail_drop_packets: NotRequired[int]
    min_threshold: NotRequired[int]
    max_threshold: NotRequired[int]
    mark_probability: NotRequired[str]


class Statistics(TypedDict):
    """Traffic, shaping, and queue statistics."""

    mode: NotRequired[str]
    packets: NotRequired[int]
    bytes: NotRequired[int]
    dscp_remarked: NotRequired[int]
    mean_input_bps: NotRequired[int]
    mean_output_bps: NotRequired[int]
    dropped_cpu: NotRequired[int]
    dropped_rx: NotRequired[int]
    dropped_total: NotRequired[int]
    cir_kbits_per_second: NotRequired[int]
    cbs_bytes: NotRequired[int]
    conformed_packets: NotRequired[int]
    conformed_bytes: NotRequired[int]
    conformed_action: NotRequired[str]
    exceeded_packets: NotRequired[int]
    exceeded_bytes: NotRequired[int]
    exceeded_action: NotRequired[str]
    bandwidth_kbps: NotRequired[int]
    burst_bytes: NotRequired[int]
    queue_length: NotRequired[int]
    queue_limit: NotRequired[int]
    packets_output: NotRequired[int]
    packets_dropped: NotRequired[int]
    packets_dropped_percent: NotRequired[int]
    bytes_output: NotRequired[int]
    bytes_dropped: NotRequired[int]
    bytes_dropped_percent: NotRequired[int]
    remaining_bandwidth_share: NotRequired[int]
    excess_rate_priority: NotRequired[int]
    excess_packets_sent: NotRequired[int]
    exponential_weight: NotRequired[int]
    dscp: NotRequired[dict[Dscp, Drop]]


class ClassEntry(TypedDict):
    """Top-level class and child policies."""

    statistics: Statistics
    service_policies: NotRequired[dict[PolicyName, dict[ClassName, Statistics]]]


class Policy(TypedDict):
    """Service policy output."""

    traffic: NotRequired[dict[ClassName, ClassEntry]]
    output_queuing: NotRequired[dict[ClassName, ClassEntry]]
    interface_total: NotRequired[Statistics]


class ShowPolicyInterfaceOutputResult(TypedDict):
    """Output policies, class counters, and DSCP drop thresholds."""

    interfaces: dict[InterfaceName, dict[PolicyName, Policy]]


_STATS = {
    r"(\S+) packets, (\S+) bytes, (?:(\S+) dscp remarked, )?"
    r"mean input rate (\S+) bits/s": (
        "packets",
        "bytes",
        "dscp_remarked",
        "mean_input_bps",
    ),
    r"Packets dropped by Congestion Management: CPU:(\S+) Rx:(\S+) Total:(\S+)": (
        "dropped_cpu",
        "dropped_rx",
        "dropped_total",
    ),
    r"cir (\S+) kbits/s, cbs (\S+) bytes": ("cir_kbits_per_second", "cbs_bytes"),
    r"conformed (\S+) packets, (\S+) bytes; action: (.+)": (
        "conformed_packets",
        "conformed_bytes",
        "conformed_action",
    ),
    r"exceeded (\S+) packets, (\S+) bytes; action: (.+)": (
        "exceeded_packets",
        "exceeded_bytes",
        "exceeded_action",
    ),
    r"bandwidth (\S+) kb/s(?:, burst (\S+) bytes)?"
    r"(?:, queue length(?:/limit)? (\S+?)(?:/(\S+))?)?": (
        "bandwidth_kbps",
        "burst_bytes",
        "queue_length",
        "queue_limit",
    ),
    r"mean input rate (\S+) bits/s, mean output rate (\S+) bits/s": (
        "mean_input_bps",
        "mean_output_bps",
    ),
    r"packets output (\S+), packets dropped (\S+) \((\S+)%\)": (
        "packets_output",
        "packets_dropped",
        "packets_dropped_percent",
    ),
    r"bytes output (\S+), bytes dropped (\S+) \((\S+)%\)": (
        "bytes_output",
        "bytes_dropped",
        "bytes_dropped_percent",
    ),
    r"remaining-bandwidth share (\S+), excess-rate-priority (\S+), "
    r"excess packets sent (\S+)": (
        "remaining_bandwidth_share",
        "excess_rate_priority",
        "excess_packets_sent",
    ),
    r"exponential weight: (\S+)": ("exponential_weight",),
}
_NUMBERS = {
    key: int for keys in _STATS.values() for key in keys if not key.endswith("_action")
}


def _drops(rows: list[str]) -> dict[str, Drop]:
    result: dict[str, Drop] = {}
    if len(rows) < 2 or " ".join(rows[0].split()) != "pkts pkts threshold probability":
        raise ValueError(f"Invalid DSCP threshold table: {rows[:1]}")
    rows.pop(0)
    keys = (
        "random_drop_packets",
        "tail_drop_packets",
        "min_threshold",
        "max_threshold",
        "mark_probability",
    )
    for row in rows:
        m = require(rf"(\d+)\s+(\S+)\s+(\S+)\s+{PAIR}\s+(\d+/\d+|-+|N/A)", row)
        entry = cells(row, keys, m.groups()[1:], dict.fromkeys(keys[:-1], int))
        insert(result, m[1], cast(Drop, entry), row)
    return result


def _statistics(mode: str | None, rows: list[str]) -> Statistics:
    result: dict = {}
    if present(mode):
        result["mode"] = mode
    while rows:
        row = rows.pop(0)
        if row == "weight random early detection:":
            continue
        if " ".join(row.split()) == "Dscp Random drop Tail drop Min/Max Mark":
            result["dscp"] = _drops(rows)
            break
        read_fields(result, row, _STATS, _NUMBERS)
    if not result:
        raise ValueError("Missing policy statistics")
    return cast(Statistics, result)


def _class(mode: str | None, rows: list[str]) -> ClassEntry:
    data = [row.strip() for row in rows]
    index = next(
        (i for i, r in enumerate(data) if r.startswith("Service-policy ")), len(data)
    )
    entry = ClassEntry(statistics=_statistics(mode, data[:index]))
    if index < len(data):
        name = require(r"Service-policy (\S+) :", data[index])[1]
        children: dict[str, Statistics] = {}
        for head, body in blocks(data[index + 1 :], r"Class '(.+)':(?: (.+))?"):
            insert(children, head[1], _statistics(head[2], body), head[0])
        entry["service_policies"] = {name: children}
    return entry


def _section(policy: dict, name: str, rows: list[str]) -> None:
    classes: dict[str, ClassEntry] = {}
    insert(policy, name, classes, name)
    # A child and its parent can both have a class-default. Only the outer
    # classes and the interface total are indented by two spaces.
    for head, body in blocks(rows, r"  (?:Class '(.+)':(?: (.+))?|Interface total:)"):
        if head[1]:
            insert(classes, head[1], _class(head[2], body), head[0])
        else:
            insert(
                policy,
                "interface_total",
                _statistics(None, [r.strip() for r in body]),
                head[0],
            )


@register(OS.ONEACCESS_ONEOS, "show policy-interface output")
class ShowPolicyInterfaceOutputParser(
    BaseParser[
        ShowPolicyInterfaceOutputResult, "ShowPolicyInterfaceOutputResultWithNulls"
    ]
):
    """Parse 'show policy-interface output'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.QOS, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPolicyInterfaceOutputResult:
        """Read output policies, class counters, and DSCP drop thresholds."""
        result = ShowPolicyInterfaceOutputResult(interfaces={})
        rows = cli_lines(output, cls.command)
        for head, body in blocks(rows, r"(.+): service-policy output (\S+)"):
            policy: dict = {}
            for section, data in blocks(body, r"(traffic|output queuing) statistics:"):
                _section(policy, section[1].replace(" ", "_"), data)
            insert(
                result["interfaces"].setdefault(port(head[1]), {}),
                head[2],
                cast(Policy, policy),
                head[0],
            )
        return result
