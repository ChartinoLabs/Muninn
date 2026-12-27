"""Parse IOS-XE FED QoS policy summary output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_qos import numbers, report
from muninn.parsers.iosxe._fields import CELL, add, is_placeholder
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_qos_policy_summary import (
        ShowPlatformSoftwareFedQosPolicySummaryResultWithNulls,
    )


PolicyName = Annotated[str, SchemaDoc("QoS policy map name.")]


class Policy(TypedDict, total=False):
    """Class group ID and policy counters."""

    cgid: str
    classes: int
    targets: int
    child: int
    cfg_err: int
    in_hw: int
    op_err: int


class ShowPlatformSoftwareFedQosPolicySummaryResult(TypedDict):
    """Policy map summaries by name."""

    policies: dict[PolicyName, Policy]


@register(OS.CISCO_IOSXE, "show platform software fed active qos policy summary")
class ShowPlatformSoftwareFedQosPolicySummaryParser(
    BaseParser[
        ShowPlatformSoftwareFedQosPolicySummaryResult,
        "ShowPlatformSoftwareFedQosPolicySummaryResultWithNulls",
    ]
):
    """Parse FED QoS policy summary output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedQosPolicySummaryResult:
        """Read the reported QoS policy summary data."""
        lines = report(output)
        lines.expect(r"Policymap Summary: \(counters\)")
        lines.expect("CGID Clases Targets Child CfgErr InHw OpErr Policy Name")
        policies: dict[str, Policy] = {}
        while lines.rows:
            row = lines.expect(rf"(\d+) ((?:{NUMBER} ){{6}})(.+)")
            if is_placeholder(row[3]):
                raise ValueError(f"Missing policy name: {row[0]}")
            counters = numbers(
                row[0],
                "classes targets child cfg_err in_hw op_err",
                re.findall(CELL, row[2]),
            )
            add(policies, row[3], {"cgid": row[1], **counters}, row[0])
        if not policies:
            raise ValueError("No policies")
        return {"policies": policies}
