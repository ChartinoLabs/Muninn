"""Parse IOS-XE steering policy cells."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._security import NUMBER, Lines, has_value
from .show_group_policy_traffic_steering_permissions import DestinationSgt, SourceSgt

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_steering_policy_cell_info import (
        ShowPlatformSoftwareSteeringPolicyCellInfoResultWithNulls,
    )


class Cell(TypedDict, total=False):
    """Policy template and reported IDs for one cell."""

    template_name: str
    number_of_policies: int
    policy_ids: list[str]


class ShowPlatformSoftwareSteeringPolicyCellInfoResult(TypedDict):
    """Cells by source and destination security group tag."""

    groups: dict[SourceSgt, dict[DestinationSgt, Cell]]


def _cell(lines: Lines) -> Cell:
    row = lines.expect(rf"Template name:\s*([^,]+),\s+No\.of Policies:\s*{NUMBER}")
    cell = Cell()
    if has_value(row[1]):
        cell["template_name"] = row[1]
    if row[2]:
        cell["number_of_policies"] = int(row[2])
    if lines.take("Policy IDs"):
        lines.expect("-+")
        ids: list[str] = []
        while policy := lines.take(r"\d+"):
            if policy[0] in ids:
                raise ValueError(f"Duplicate policy ID: {policy[0]}")
            ids.append(policy[0])
        if not ids and cell.get("number_of_policies") != 0:
            raise ValueError(f"Missing policy IDs before: {lines.next_line}")
        cell["policy_ids"] = ids
    return cell


@register(
    OS.CISCO_IOSXE,
    r"show platform software steering-policy forwarding-manager switch "
    r"(?P<switch>[^\s|]+) F0 cell-info",
    doc_template="show platform software steering-policy forwarding-manager switch "
    "<switch> F0 cell-info",
)
@register(
    OS.CISCO_IOSXE,
    "show platform software steering-policy forwarding-manager F0 cell-info",
)
class ShowPlatformSoftwareSteeringPolicyCellInfoParser(
    BaseParser[
        ShowPlatformSoftwareSteeringPolicyCellInfoResult,
        "ShowPlatformSoftwareSteeringPolicyCellInfoResultWithNulls",
    ]
):
    """Parse steering policy cells."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareSteeringPolicyCellInfoResult:
        """Read steering policy cells."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect("Forwarding Manager FP steering-policy cell Information")
        result = ShowPlatformSoftwareSteeringPolicyCellInfoResult(groups={})
        while lines.rows:
            row = lines.expect(r"SGT:\s*(\d+),\s*DGT:\s*(\d+)")
            add(result["groups"].setdefault(row[1], {}), row[2], _cell(lines), row[0])
        if not result["groups"]:
            raise ValueError("Missing steering cells")
        return result
