"""Parse IOS-XE FED QoS interface NPI output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_qos import (
    HEX,
    Policy,
    fields,
    numbers,
    policy,
    report,
    true_false,
)
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_qos_interface_npi import (
        ShowPlatformSoftwareFedQosInterfaceNpiResultWithNulls,
    )


ClassName = Annotated[str, SchemaDoc("Class map name.")]
TccgId = Annotated[str, SchemaDoc("TCCG number.")]
ActionId = Annotated[str, SchemaDoc("Action number within a TCCG.")]
DiscardClass = Annotated[str, SchemaDoc("Discard class number.")]
SourceValue = Annotated[str, SchemaDoc("Input marking value.")]


class ClassMap(TypedDict):
    """Class identifiers, references and optional filter."""

    cgid: str
    clid: str
    tccg_ref_count: NotRequired[int]
    null_bind_count: NotRequired[int]
    class_seq_no: NotRequired[str]
    child_classes: NotRequired[int]
    filter: NotRequired[str]
    value: NotRequired[str]


class TableMap(TypedDict):
    """Marking table and its default action."""

    table_id: str
    name: str
    source: str
    destination: str
    mappings: dict[SourceValue, int]
    default_value: NotRequired[int]
    default_behavior: str


class Threshold(TypedDict, total=False):
    """Discard thresholds in the WRED threshold unit."""

    min_thresh: int
    max_thresh: int
    mark_prob_denom: int


class Wred(TypedDict):
    """WRED parameters and discard classes."""

    mode: str
    threshold_unit: str
    exponential_weighting_constant: NotRequired[int]
    configured_discard_classes: NotRequired[int]
    discard_classes: dict[DiscardClass, Threshold]


class Action(TypedDict, total=False):
    """Marking or queue parameters for one action."""

    action_type: str
    marking_method: str
    mark_value: int
    mark_type: str
    qos_group: int
    traffic_class: int
    discard_class: int
    table_map: TableMap
    attributes: str
    attribute_names: list[str]
    queue_id: str
    default_queue: bool
    queue_limit_bytes: int
    bandwidth_remaining_ratio: int
    shape_cir: int
    priority_level: int
    wred: Wred


class Tccg(TypedDict):
    """Target class and its numbered actions."""

    class_map_name: str
    clid: str
    child_cgid: str
    null_bind: NotRequired[bool]
    actions: NotRequired[dict[ActionId, Action]]


class Tcg(TypedDict):
    """TCG states, parent information and action counts."""

    config_state: NotRequired[str]
    operational_state: NotRequired[str]
    parent_info: list[str]
    child_tcgs: NotRequired[int]
    mark_action_count: NotRequired[int]
    police_action_count: NotRequired[int]
    queue_action_count: NotRequired[int]
    tccg_count: NotRequired[int]
    tccgs: dict[TccgId, Tccg]


class ShowPlatformSoftwareFedQosInterfaceNpiResult(TypedDict):
    """Interface policy, class maps and target classification data."""

    policy: Policy
    class_maps: dict[ClassName, ClassMap]
    tcg: Tcg


def _class_maps(lines: Lines) -> dict[str, ClassMap]:
    lines.expect("Classmap Information")
    maps: dict[str, ClassMap] = {}
    while h := lines.take(rf"Class name: (.+)\(cgid: ({HEX}), clid: ({HEX})\)"):
        data = fields(
            lines,
            {
                "TCCG ref count": "tccg_ref_count",
                "NULL Bind count": "null_bind_count",
                "Class seq no.": "class_seq_no",
                "No of child classes": "child_classes",
                "Filter": "filter",
                "Value": "value",
            },
            "tccg_ref_count null_bind_count child_classes",
        )
        add(maps, h[1], {"cgid": h[2], "clid": h[3], **data}, h[0])
    if not maps:
        raise ValueError(f"Missing class map: {lines.next_line}")
    return maps


def _table_map(lines: Lines) -> TableMap:
    oid = lines.expect(rf"Table id: ({HEX})")[1]
    name = lines.expect("Table Name: (.+)")[1]
    h = lines.expect("Map: (.+) -> (.+)")
    mappings: dict[str, int] = {}
    while row := lines.take(r"(\d+) -> (\d+)"):
        add(mappings, row[1], int(row[2]), row[0])
    return TableMap(
        table_id=oid,
        name=name,
        source=h[1],
        destination=h[2],
        mappings=mappings,
        **fields(lines, {"Default value": "default_value"}, "default_value"),
        default_behavior=lines.expect("Default Behavior: (.+)")[1],
    )


def _wred(lines: Lines) -> Wred:
    h = lines.expect("Mode: (.+), Threshold unit: (.+)")
    params = lines.expect(
        rf"Exponential weighting constant: ({NUMBER}),"
        rf" Configured discard classes: ({NUMBER})"
    )
    lines.expect("Discard Class Min Thresh Max Thresh Mark Prob Denom")
    classes: dict[str, Threshold] = {}
    while row := lines.take(r"(\d+) (.+)"):
        data = numbers(
            row[0], "min_thresh max_thresh mark_prob_denom", re.findall(CELL, row[2])
        )
        add(classes, row[1], cast(Threshold, data), row[0])
    if not classes:
        raise ValueError(f"Missing discard classes: {lines.next_line}")
    return Wred(
        mode=h[1],
        threshold_unit=h[2],
        **numbers(
            params[0],
            "exponential_weighting_constant configured_discard_classes",
            [params[1], params[2]],
        ),
        discard_classes=classes,
    )


def _queue(lines: Lines, action: Action) -> None:
    attrs = lines.expect(rf"Attributes: ({HEX}) \((.+)\)")
    action["attributes"] = attrs[1]
    action["attribute_names"] = attrs[2].split(", ")
    action["queue_id"] = lines.expect(r"Queue id: (\d+)")[1]
    if (default := true_false(lines, "Default queue")) is not None:
        action["default_queue"] = default
    lines.expect("Queue Parameters")
    if (limit := lines.number(rf"Queue limit: ({NUMBER})(?: Bytes)?")) is not None:
        action["queue_limit_bytes"] = limit
    if (ratio := lines.number(rf"Bandwidth remaining ratio: ({NUMBER})")) is not None:
        action["bandwidth_remaining_ratio"] = ratio
    if lines.take("Shape Parameters"):
        if (cir := lines.number(rf"CIR: ({NUMBER})")) is not None:
            action["shape_cir"] = cir
    if lines.take("Priority Parameters"):
        if (level := lines.number(rf"Level: ({NUMBER})")) is not None:
            action["priority_level"] = level
    if lines.take("WRED Parameters"):
        action["wred"] = _wred(lines)


def _action(lines: Lines) -> Action:
    kind = lines.expect("Action Type: (.+)")[1]
    if lines.next_line.startswith("Attributes:"):
        action = Action(action_type=kind)
        _queue(lines, action)
        return action
    data = fields(
        lines,
        {
            "Marking Method": "marking_method",
            "Mark value": "mark_value",
            "Mark Type": "mark_type",
            "QoS Group": "qos_group",
            "Traffic Class": "traffic_class",
            "Discard Class": "discard_class",
        },
        "mark_value qos_group traffic_class discard_class",
    )
    action = cast(Action, {"action_type": kind, **data})
    if lines.next_line.startswith("Table id:"):
        action["table_map"] = _table_map(lines)
    return action


def _tcg(lines: Lines) -> Tcg:
    lines.expect("TCG Information")
    lines.expect("NPI TCG Values:")
    data: dict[str, object] = {
        **fields(
            lines,
            {"Config state": "config_state", "Operational state": "operational_state"},
        ),
        "parent_info": lines.expect(r"Parent Info: \[(.+)\]")[1].split(", "),
    }
    labels = {
        "No of Child TCGs": "child_tcgs",
        "Mark Action count": "mark_action_count",
        "Police Action count": "police_action_count",
        "Queue Action count": "queue_action_count",
        "No of TCCGs": "tccg_count",
    }
    data.update(fields(lines, labels, " ".join(labels.values())))
    groups: dict[str, Tccg] = {}
    while lines.rows:
        h = lines.expect(r"TCCG (\d+):")
        name = lines.expect(rf"Class-map name: (.+)\(({HEX})\)")
        group = Tccg(
            class_map_name=name[1],
            clid=name[2],
            child_cgid=lines.expect(rf"Child cgid: ({HEX})")[1],
        )
        if (null_bind := true_false(lines, "Null Bind")) is not None:
            group["null_bind"] = null_bind
        while row := lines.take(r"Action (\d+)"):
            add(group.setdefault("actions", {}), row[1], _action(lines), row[0])
        add(groups, h[1], group, h[0])
    data["tccgs"] = groups
    return cast(Tcg, data)


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) egress type-queue npi"
    r" detailed",
    doc_template=(
        "show platform software fed <mode> qos interface <interface> egress"
        " type-queue npi detailed"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) egress type-queue npi"
    r" detailed",
    doc_template=(
        "show platform software fed switch <switch> qos interface <interface>"
        " egress type-queue npi detailed"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) ingress npi detailed",
    doc_template=(
        "show platform software fed <mode> qos interface <interface> ingress"
        " npi detailed"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) qos interface"
    r" (?P<interface>[a-zA-Z][a-zA-Z-]*\s?\d[^\s|]*) ingress npi detailed",
    doc_template=(
        "show platform software fed switch <switch> qos interface <interface>"
        " ingress npi detailed"
    ),
)
class ShowPlatformSoftwareFedQosInterfaceNpiParser(
    BaseParser[
        ShowPlatformSoftwareFedQosInterfaceNpiResult,
        "ShowPlatformSoftwareFedQosInterfaceNpiResultWithNulls",
    ]
):
    """Parse FED QoS interface NPI output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedQosInterfaceNpiResult:
        """Read the reported QoS interface NPI data."""
        lines = report(output)
        return ShowPlatformSoftwareFedQosInterfaceNpiResult(
            policy=policy(lines), class_maps=_class_maps(lines), tcg=_tcg(lines)
        )
