"""Parse show wireless cts summary on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._wireless import PolicyProfile, aligned_row, fields, heading
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_cts_summary import (
        ShowWirelessCtsSummaryResultWithNulls,
    )


FlexProfile = Annotated[str, SchemaDoc("Flex profile name.")]


class CtsSettings(TypedDict):
    """Enforcement and tagging configuration."""

    sgacl_enforcement: NotRequired[str]
    inline_tagging: NotRequired[str]
    default_sgt: NotRequired[int]


class ShowWirelessCtsSummaryResult(TypedDict):
    """Local and flex mode CTS settings by profile name."""

    local_mode: NotRequired[dict[PolicyProfile, CtsSettings]]
    flex_mode: NotRequired[dict[FlexProfile, CtsSettings]]


_ROW = rf"(\S+)\s+(?P<sgacl_enforcement>{CELL})\s+(?P<inline_tagging>{CELL})"


def _profiles(lines: Lines, pattern: str, columns: str) -> dict[str, CtsSettings]:
    profiles: dict[str, CtsSettings] = {}
    while lines.next_line and lines.next_line != "Flex Mode CTS Configuration":
        row = aligned_row(
            pattern,
            lines.rows.popleft(),
            columns,
            "SGACL",
            "Inline",
            *(("Default-Sgt",) if "Default-Sgt" in columns else ()),
        )
        add(profiles, row[1], cast(CtsSettings, fields(row, "default_sgt")), row[0])
    if not profiles:
        raise ValueError("Missing CTS profiles")
    return profiles


@register(OS.CISCO_IOSXE, "show wireless cts summary")
class ShowWirelessCtsSummaryParser(
    BaseParser[ShowWirelessCtsSummaryResult, "ShowWirelessCtsSummaryResultWithNulls"]
):
    """Parse show wireless cts summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.WIRELESS, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowWirelessCtsSummaryResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        result = ShowWirelessCtsSummaryResult()
        if lines.take("Local Mode CTS Configuration"):
            columns = lines.next_line
            heading(
                lines,
                "Policy Profile Name SGACL Enforcement Inline-Tagging Default-Sgt",
            )
            result["local_mode"] = _profiles(
                lines, _ROW + rf"\s+(?P<default_sgt>{NUMBER})", columns
            )
        if lines.take("Flex Mode CTS Configuration"):
            columns = lines.next_line
            heading(lines, "Flex Profile Name SGACL Enforcement Inline-Tagging")
            result["flex_mode"] = _profiles(lines, _ROW, columns)
        lines.finish()
        if not result:
            raise ValueError("Missing wireless CTS report")
        return result
