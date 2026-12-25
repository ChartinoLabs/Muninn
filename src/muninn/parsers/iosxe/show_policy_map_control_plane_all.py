"""Parse IOS-XE show policy-map control-plane all output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._inspect import join_class_headers
from muninn.parsers.iosxe._policy_map_stats import (
    CLASS_HEADER,
    ClassName,
    ClassStats,
    PolicyName,
    read_stats,
)
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_map_control_plane_all import (
        ShowPolicyMapControlPlaneAllResultWithNulls,
    )

Direction = Annotated[str, SchemaDoc("Service policy direction.")]
QosField = Annotated[str, SchemaDoc("QoS field to set.")]
QosValue = Annotated[str, SchemaDoc("Value assigned to the QoS field.")]


class Marker(TypedDict):
    """QoS marker statistics state."""

    marker_statistics: NotRequired[str]


class ClassMap(ClassStats):
    """Control plane class and optional QoS marking."""

    qos_set: NotRequired[dict[QosField, dict[QosValue, Marker]]]


class PolicyMap(TypedDict):
    """Classes of a control plane service policy in one direction."""

    classes: NotRequired[dict[ClassName, ClassMap]]


class ShowPolicyMapControlPlaneAllResult(TypedDict):
    """Service policies attached to the control plane."""

    policy_maps: dict[PolicyName, dict[Direction, PolicyMap]]


def _classes(lines: Lines) -> dict[str, ClassMap]:
    classes: dict[str, ClassMap] = {}
    while header := lines.take(CLASS_HEADER):
        entry = ClassMap(match_type=header[2])
        read_stats(lines, entry)
        if lines.take("QoS Set"):
            setting = lines.expect(r"(ip \S+) (\S+)")
            marker = Marker()
            if status := lines.value(r"Marker statistics: (.+)"):
                marker["marker_statistics"] = status
            entry["qos_set"] = {setting[1]: {setting[2]: marker}}
        add(classes, header[1], entry, header[0])
    return classes


@register(OS.CISCO_IOSXE, "show policy-map control-plane all")
class ShowPolicyMapControlPlaneAllParser(
    BaseParser[
        ShowPolicyMapControlPlaneAllResult,
        "ShowPolicyMapControlPlaneAllResultWithNulls",
    ]
):
    """Parse show policy-map control-plane all output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> ShowPolicyMapControlPlaneAllResult:
        """Read the reported policy-map control-plane all data."""
        lines = Lines("\n".join(cli_lines(join_class_headers(output))))
        lines.expect("Control Plane")
        policies: dict[str, dict[str, PolicyMap]] = {}
        while lines.rows:
            header = lines.expect(r"Service-policy (\S+): (\S+)")
            policy = PolicyMap()
            if classes := _classes(lines):
                policy["classes"] = classes
            add(policies.setdefault(header[2], {}), header[1], policy, header[0])
        if not policies:
            raise ValueError("Missing control plane service policy")
        return ShowPolicyMapControlPlaneAllResult(policy_maps=policies)
