"""Parse IOS-XE show segment-routing traffic-eng policy all."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._segment_routing import PolicyName, check_key, sr_lines
from ._sr_policy import Policy, read_policy

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_segment_routing_traffic_eng_policy import (
        ShowSegmentRoutingTrafficEngPolicyResultWithNulls,
    )


class ShowSegmentRoutingTrafficEngPolicyResult(TypedDict):
    """SR-TE policies by name."""

    policies: dict[PolicyName, Policy]


@register(
    OS.CISCO_IOSXE,
    r"show segment-routing traffic-eng policy name (?P<name>[^\s|]+)",
    doc_template="show segment-routing traffic-eng policy name <name>",
)
@register(OS.CISCO_IOSXE, "show segment-routing traffic-eng policy all")
class ShowSegmentRoutingTrafficEngPolicyParser(
    BaseParser[
        ShowSegmentRoutingTrafficEngPolicyResult,
        "ShowSegmentRoutingTrafficEngPolicyResultWithNulls",
    ]
):
    """Parse show segment-routing traffic-eng policy all on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSegmentRoutingTrafficEngPolicyResult:
        """Read policies keyed by their printed names."""
        lines = sr_lines(output)
        policies: dict[str, Policy] = {}
        while lines.line:
            header = lines.line
            name, policy = read_policy(lines)
            check_key(policies, name, header)
            policies[name] = policy
        if not policies:
            raise ValueError("Missing SR-TE policies")
        return {"policies": policies}
