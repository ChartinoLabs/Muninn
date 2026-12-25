"""Parse the IOS-XE Smart Licensing usage report table."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import UNSET
from ._fields import add, cli_lines, report_cells

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_license_rum_id_all import (
        ShowLicenseRumIdAllResultWithNulls,
    )

ReportId = Annotated[str, SchemaDoc("Smart Licensing usage report ID.")]


class Report(TypedDict):
    """State, flag, and feature for a usage report."""

    state: str
    flag: NotRequired[str]
    feature_name: NotRequired[str]


class ShowLicenseRumIdAllResult(TypedDict):
    """Usage reports keyed by report ID."""

    reports: dict[ReportId, Report]


@register(OS.CISCO_IOSXE, "show license rum id all")
class ShowLicenseRumIdAllParser(
    BaseParser[ShowLicenseRumIdAllResult, "ShowLicenseRumIdAllResultWithNulls"]
):
    """Parse the IOS-XE Smart Licensing usage report table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowLicenseRumIdAllResult:
        """Read report rows following the feature name heading."""
        lines = cli_lines(output)
        if (
            len(lines) < 3
            or lines[0] != "Smart Licensing Usage Report:"
            or lines[1].strip("=")
            or " ".join(lines[2].split()) != "Report Id, State, Flag, Feature Name"
        ):
            raise ValueError(f"Invalid usage report heading: {lines[:3]}")
        result = ShowLicenseRumIdAllResult(reports={})
        starts = [
            lines[2].index(label) for label in ("Report", "State", "Flag", "Feature")
        ]
        for line in lines[3:]:
            report_id, state, flag, feature = report_cells(line, starts)
            if not report_id.isdecimal() or not state:
                raise ValueError(f"Invalid usage report: {line}")
            entry = Report(state=state)
            if flag and flag.casefold() not in UNSET:
                entry["flag"] = flag
            if feature and feature.casefold() not in UNSET:
                entry["feature_name"] = feature
            add(result["reports"], report_id, entry, line)
        if not result["reports"]:
            raise ValueError("Missing license usage reports")
        return result
