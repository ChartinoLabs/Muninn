"""Parse IOS-XE steering policy summaries and AOM references."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import NUMBER as COUNT
from ._evpn import wrapped_rows
from ._fields import add, cli_lines
from ._l2vpn import match_columns
from ._sdwan_tables import PolicyName
from ._security import Lines, counters

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_steering_policy_summary import (
        ShowPlatformSoftwareSteeringPolicySummaryResultWithNulls,
    )


class Policy(TypedDict, total=False):
    """Index, references, and entries reported for a policy."""

    index: int
    num_ref: int
    num_entries: int
    aom_id: int
    ref_aom_id: int


class ShowPlatformSoftwareSteeringPolicySummaryResult(TypedDict):
    """Forwarding manager policies by name."""

    policies: dict[PolicyName, Policy]


@register(
    OS.CISCO_IOSXE,
    r"show platform software steering-policy forwarding-manager switch "
    r"(?P<switch>[^\s|]+) F0 policy-aom-info",
    doc_template="show platform software steering-policy forwarding-manager switch "
    "<switch> F0 policy-aom-info",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software steering-policy forwarding-manager switch "
    r"(?P<switch>[^\s|]+) F0 policy-summary",
    doc_template="show platform software steering-policy forwarding-manager switch "
    "<switch> F0 policy-summary",
)
@register(
    OS.CISCO_IOSXE,
    "show platform software steering-policy forwarding-manager F0 policy-summary",
)
class ShowPlatformSoftwareSteeringPolicySummaryParser(
    BaseParser[
        ShowPlatformSoftwareSteeringPolicySummaryResult,
        "ShowPlatformSoftwareSteeringPolicySummaryResultWithNulls",
    ]
):
    """Parse steering policy summaries and AOM references."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareSteeringPolicySummaryResult:
        """Read steering policy summaries and AOM references."""
        lines = Lines.from_rows(cli_lines(output, aligned=True))
        heading = lines.next_line
        if lines.take(r"Policy\s+Index\s+aom-id\s+Num Ref\s+Ref aom-id"):
            keys = ("index", "aom_id", "num_ref", "ref_aom_id")
        else:
            lines.expect(r"Policy\s+Index\s+Num Ref\s+Num Entries")
            keys = ("index", "num_ref", "num_entries")
        lines.expect("-+")
        result = ShowPlatformSoftwareSteeringPolicySummaryResult(policies={})
        starts = [0, *(m.end() for m in re.finditer(r"\s{2,}", heading))]
        pattern = re.compile(r"(\S+)" + rf"\s+({COUNT})" * len(keys))
        for line, _ in wrapped_rows(((line, starts) for line in lines.rows), 1):
            row = match_columns(pattern, line.lstrip(), starts)
            values = dict(zip(keys, row.groups()[1:], strict=True))
            entry = cast(Policy, counters(row[0], **values))
            add(result["policies"], row[1], entry, row[0])
        if not result["policies"]:
            raise ValueError("Missing steering policies")
        return result
