"""Parse detailed IOS-XE Smart Licensing usage reports."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import add, blocks, cli_lines, labeled_fields
from .show_license_rum_id_all import ReportId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_license_rum_id_detail import (
        ShowLicenseRumIdDetailResultWithNulls,
    )


class Udi(TypedDict):
    """Product and serial numbers in the UDI."""

    pid: NotRequired[str]
    serial: NotRequired[str]


class ReportDetail(TypedDict):
    """Metric identity, report links, lifecycle, and transaction details."""

    metric_name: NotRequired[str]
    feature_name: NotRequired[str]
    metric_value: NotRequired[str]
    udi: NotRequired[Udi]
    previous_report_id: NotRequired[str]
    next_report_id: NotRequired[str]
    state: str
    state_change_reason: NotRequired[str]
    close_reason: NotRequired[str]
    start_time: NotRequired[str]
    end_time: NotRequired[str]
    storage_state: NotRequired[str]
    transaction_id: NotRequired[str]
    transaction_message: NotRequired[str]


class ShowLicenseRumIdDetailResult(TypedDict):
    """Usage reports by printed report ID."""

    reports: dict[ReportId, ReportDetail]


_LABELS = {
    label: label.lower().replace(" ", "_")
    for label in (
        "Metric Name",
        "Feature Name",
        "Metric Value",
        "UDI",
        "Previous Report Id",
        "Next Report Id",
        "State",
        "State Change Reason",
        "Close Reason",
        "Start Time",
        "End Time",
        "Storage State",
        "Transaction ID",
        "Transaction Message",
    )
}


def _report(lines: list[str]) -> ReportDetail:
    parts = []
    for line in lines:
        if line.startswith(("Previous Report Id:", "State:", "Start Time:")):
            parts.extend(re.split(r",\s+(?=[^,:]+:)", line, maxsplit=1))
        else:
            parts.append(line)
    fields = labeled_fields(parts, _LABELS)
    if "state" not in fields:
        raise ValueError(f"Missing report state: {lines}")
    if "udi" in fields:
        match = re.fullmatch(r"PID:([^,]+),SN:(\S+)", str(fields["udi"]))
        if not match:
            raise ValueError(f"Invalid UDI: {fields['udi']}")
        fields["udi"] = labeled_fields(
            str(fields["udi"]).split(","), {"PID": "pid", "SN": "serial"}
        )
    return cast(ReportDetail, fields)


@register(
    OS.CISCO_IOSXE,
    r"show license rum id (?P<report>\d+) detail",
    doc_template="show license rum id <report> detail",
)
class ShowLicenseRumIdDetailParser(
    BaseParser[ShowLicenseRumIdDetailResult, "ShowLicenseRumIdDetailResultWithNulls"]
):
    """Parse detailed IOS-XE Smart Licensing usage reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowLicenseRumIdDetailResult:
        """Split paired labels while retaining commas inside metric values."""
        lines = cli_lines(output)
        if (
            len(lines) < 2
            or lines[0] != "Smart Licensing Usage Report Detail:"
            or lines[1].strip("=")
        ):
            raise ValueError(f"Invalid usage report heading: {lines[:2]}")
        result = ShowLicenseRumIdDetailResult(reports={})
        for header, body in blocks(lines[2:], r"Report Id:\s+(\d+)"):
            add(result["reports"], header[1], _report(body), header[0])
        if not result["reports"]:
            raise ValueError("Missing license usage reports")
        return result
