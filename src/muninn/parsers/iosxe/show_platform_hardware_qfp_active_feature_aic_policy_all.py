"""Parse IOS-XE QFP AIC policy summaries."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, sparse_row
from muninn.parsers.iosxe._inspect import NUMBER, counters
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_aic_policy_all import (  # noqa: E501
        QfpAicPolicyAllResultWithNulls,
    )


CgId = Annotated[str, SchemaDoc("Policy CG ID.")]


class Policy(TypedDict):
    """Policy label and dirty flag."""

    label: NotRequired[int]
    dirty_flag: NotRequired[bool | str]


class QfpAicPolicyAllResult(TypedDict):
    """AIC policy counts and policy list by CG ID."""

    protocol: str
    downloaded_policies: NotRequired[int]
    active_policies: NotRequired[int]
    dirty_policies: NotRequired[int]
    policies: dict[CgId, Policy]


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp active feature "
    r"aic (?P<protocol>[^|\s]+) policy all",
    doc_template="show platform hardware qfp active feature aic <protocol> policy all",
)
class QfpAicPolicyAllParser(
    BaseParser[QfpAicPolicyAllResult, "QfpAicPolicyAllResultWithNulls"]
):
    """Parse AIC policy summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> QfpAicPolicyAllResult:
        """Read AIC policy summaries from CLI output."""
        lines = Lines(
            output, r"show platform hardware qfp active feature aic \S+ policy all"
        )
        protocol = lines.expect(r"AIC (\S+) policy summary")[1]
        result = QfpAicPolicyAllResult(protocol=protocol, policies={})
        if (
            count := lines.number(r"Number of downloaded policies:\s*(.+)")
        ) is not None:
            result["downloaded_policies"] = count
        if (count := lines.number(r"Number of active policies:\s*(.+)")) is not None:
            result["active_policies"] = count
        if (count := lines.number(r"Number of dirty policies:\s*(.+)")) is not None:
            result["dirty_policies"] = count
        lines.expect("Policy list")
        header = lines.expect(r"Cg_id\s+Label\s+Dirty flag")[0]
        gaps = (header.index("Label") - 1, header.index("Dirty") - 1)
        lines.expect(SEPARATOR_DASH)
        pattern = rf"(\d+)\s+({NUMBER})\s+({CELL})"
        while lines.rows:
            if not (row := lines.take(pattern)):
                lines.rows[0] = sparse_row(lines.next_line, gaps)
                row = lines.expect(pattern)
            policy = Policy(**counters(label=row[2]))
            if has_value(row[3]):
                policy["dirty_flag"] = {"true": True, "false": False}.get(
                    row[3].lower(), row[3]
                )
            add(result["policies"], row[1], policy, row[0])
        if not result["policies"] and result.get("downloaded_policies") != 0:
            raise ValueError("Missing AIC policy rows")
        return result
