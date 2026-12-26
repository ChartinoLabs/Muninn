"""Parse show ap rf-profile summary on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._wireless import (
    WORDS,
    aligned_row,
    fields,
    heading,
    read_count,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ap_rf_profile_summary import (
        ShowApRfProfileSummaryResultWithNulls,
    )


RfProfileName = Annotated[str, SchemaDoc("RF profile name.")]


class RfProfile(TypedDict):
    """RF profile configuration summary."""

    band_ghz: NotRequired[float]
    description: NotRequired[str]
    state: NotRequired[str]


class ShowApRfProfileSummaryResult(TypedDict):
    """RF profiles by name and printed total."""

    number_of_rf_profiles: NotRequired[int]
    rf_profiles: dict[RfProfileName, RfProfile]


_COUNT = rf"Number of RF-profiles:\s*({NUMBER})"
_ROW = (
    rf"(\S+)\s+(?:(\d+(?:\.\d+)?) GHz|{MISSING})\s+"
    rf"(?:(?P<description>.+?)\s+)?(?P<state>{CELL})"
)


@register(OS.CISCO_IOSXE, "show ap rf-profile summary")
class ShowApRfProfileSummaryParser(
    BaseParser[ShowApRfProfileSummaryResult, "ShowApRfProfileSummaryResultWithNulls"]
):
    """Parse show ap rf-profile summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowApRfProfileSummaryResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        count = read_count(lines, "Number of RF-profiles")
        columns = lines.next_line
        heading(lines, "RF Profile Name Band Description State")
        profiles: dict[str, RfProfile] = {}
        while lines.next_line and not lines.take("={3,}"):
            row = aligned_row(
                _ROW,
                lines.rows.popleft(),
                columns,
                "Band",
                "Description",
                "State",
                token_pattern=WORDS,
            )
            entry = fields(row)
            if row[2]:
                entry["band_ghz"] = float(row[2])
            add(profiles, row[1], cast(RfProfile, entry), row[0])
        if lines.next_line:
            footer = lines.expect(_COUNT)
            if footer[1].isdecimal() and int(footer[1]) != count:
                raise ValueError(f"Conflicting RF profile count: {footer[0]}")
        lines.finish()
        if not profiles and count:
            raise ValueError("Missing RF profiles")
        result = ShowApRfProfileSummaryResult(rf_profiles=profiles)
        if count is not None:
            result["number_of_rf_profiles"] = count
        return result
