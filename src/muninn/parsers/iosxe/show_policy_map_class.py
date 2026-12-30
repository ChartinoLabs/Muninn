"""Parse IOS-XE show policy-map class output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import TimedHeader, command_body, timed_header
from muninn.parsers.iosxe._fields import add, blocks
from muninn.parsers.iosxe._inspect import NUMBER, counters, join_class_headers
from muninn.parsers.iosxe._policy_map_stats import (
    CLASS_HEADER,
    ClassName,
    ClassStats,
    PolicyName,
    read_stats,
)
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe.show_policy_map_interface import _ACTION_RE
from muninn.parsers.iosxe.show_policy_map_target_service_group import (
    Queueing,
    _queueing,
)
from muninn.parsers.iosxe.show_policy_map_type_queueing_interface_output import (
    Shape,
    _shape,
)
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_map_class import (
        ShowPolicyMapClassResultWithNulls,
    )


class Priority(TypedDict, total=False):
    """Priority level and percentage allocation."""

    level: int
    percent: int


class ClassEntry(TypedDict):
    """Configuration printed for the selected class."""

    priority: Priority


class PoliceEntry(TypedDict, total=False):
    """Policer settings and counters printed by the class filter."""

    cir_bps: int
    bc_bytes: int
    be_bytes: int
    conformed_packets: int
    conformed_bytes: int
    conformed_action: str
    conformed_bps: int
    exceeded_packets: int
    exceeded_bytes: int
    exceeded_action: str
    exceeded_bps: int
    violated_packets: int
    violated_bytes: int
    violated_action: str
    violated_bps: int


class SelectedClass(ClassStats):
    """A selected class can have incomplete queue and police counters."""

    queueing: NotRequired[Queueing]
    shape: NotRequired[Shape]
    police: NotRequired[PoliceEntry]


class ServicePolicyEntry(TypedDict):
    """An attached policy, with statistics only when the class matches."""

    direction: str
    classes: NotRequired[dict[ClassName, SelectedClass]]


class InterfaceEntry(TypedDict):
    """Service policies attached to the interface."""

    service_policies: dict[PolicyName, ServicePolicyEntry]


class ShowPolicyMapClassResult(TimedHeader):
    """Configured classes or service policies on the reported interfaces."""

    classes: NotRequired[dict[ClassName, ClassEntry]]
    interfaces: NotRequired[dict[InterfaceName, InterfaceEntry]]


def _police(lines: Lines) -> PoliceEntry:
    values: dict[str, object] = {}
    if config := lines.take(
        rf"cir ({NUMBER}) bps, bc ({NUMBER}) bytes, be ({NUMBER}) bytes"
    ):
        values.update(
            counters(cir_bps=config[1], bc_bytes=config[2], be_bytes=config[3])
        )
    for outcome in ("conformed", "exceeded", "violated"):
        row = lines.take(rf"{outcome} ({NUMBER}) packets, ({NUMBER}) bytes; actions:")
        if row:
            for key, value in counters(packets=row[1], bytes=row[2]).items():
                values[f"{outcome}_{key}"] = value
            values[f"{outcome}_action"] = lines.expect(_ACTION_RE.pattern)[1]
    if rate := lines.take(
        rf"conformed ({NUMBER}) bps, exceeded ({NUMBER}) bps, violated ({NUMBER}) bps"
    ):
        values.update(
            counters(conformed_bps=rate[1], exceeded_bps=rate[2], violated_bps=rate[3])
        )
    return cast(PoliceEntry, values)


def _selected_class(match_type: str, rows: list[str]) -> SelectedClass:
    lines = Lines.from_rows(rows)
    entry = SelectedClass(match_type=match_type)
    read_stats(lines, entry)
    lines.take("Queueing")
    if queue := _queueing(lines):
        entry["queueing"] = queue
    if shape := _shape(lines):
        entry["shape"] = shape
    if lines.take("police:"):
        entry["police"] = _police(lines)
    lines.finish()
    return entry


def _interface_policies(lines: Lines) -> dict[InterfaceName, InterfaceEntry]:
    interfaces: dict[InterfaceName, InterfaceEntry] = {}
    for interface, rows in blocks(list(lines.rows), INTERFACE_NAME):
        name = canonical_interface_name(interface[0], os=OS.CISCO_IOSXE)
        policies: dict[str, ServicePolicyEntry] = {}
        for policy, body in blocks(rows, r"Service-policy (\S+):\s+(\S+)"):
            entry = ServicePolicyEntry(direction=policy[1])
            for header, stats in blocks(body, CLASS_HEADER):
                add(
                    entry.setdefault("classes", {}),
                    header[1],
                    _selected_class(header[2], stats),
                    header[0],
                )
            add(policies, policy[2], entry, policy[0])
        if not policies:
            raise ValueError(f"Missing service policy for {interface[0]}")
        add(interfaces, name, InterfaceEntry(service_policies=policies), interface[0])
    if not interfaces:
        raise ValueError("Missing service policy interfaces")
    return interfaces


@register(
    OS.CISCO_IOSXE,
    r"show policy-map (?P<policy_name>[^\s|]+) class (?P<class_name>[^\s|]+)",
    doc_template="show policy-map <policy-name> class <class-name>",
)
class ShowPolicyMapClassParser(
    BaseParser[ShowPolicyMapClassResult, "ShowPolicyMapClassResultWithNulls"]
):
    """Parse show policy-map class output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> ShowPolicyMapClassResult:
        """Read the reported policy-map class data."""
        body = command_body(output, r"show policy-map \S+ class \S+")
        lines = Lines(join_class_headers(body))
        if not lines.next_line.startswith("Class "):
            report = timed_header(lines)
            return ShowPolicyMapClassResult(
                **report, interfaces=_interface_policies(lines)
            )
        header = lines.expect(r"Class (\S+)")
        row = lines.expect(rf"priority level ({NUMBER}) ({NUMBER}) \(%\)")
        lines.finish()
        entry = ClassEntry(priority=Priority(**counters(level=row[1], percent=row[2])))
        return ShowPolicyMapClassResult(classes={header[1]: entry})
