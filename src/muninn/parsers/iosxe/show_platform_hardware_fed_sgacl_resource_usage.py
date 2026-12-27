"""Parse IOS-XE FED SGACL hardware resource usage."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_access import (
    AsicId,
    column_rows,
    fed_lines,
    heading,
    table_rows,
    values,
)
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_sgacl_resource_usage import (
        ShowPlatformHardwareFedSgaclResourceUsageResultWithNulls,
    )


ResourceName = Annotated[str, SchemaDoc("Hardware resource name.")]
HardwareId = Annotated[str, SchemaDoc("Hardware device ID.")]


class Usage(TypedDict, total=False):
    """Entry usage and threshold state."""

    used: int
    max: int
    percent_used: int
    state: str


class Thresholds(TypedDict, total=False):
    """Configured thresholds."""

    upper: int
    lower: int


class TcamUsage(TypedDict, total=False):
    """SGACL TCAM usage."""

    total_used: int
    percent_used: int


class Resources(TypedDict):
    """Hardware resource counters and configuration."""

    thresholds: dict[ResourceName, Thresholds]
    entries: dict[ResourceName, Usage]
    sgacl_tcam_entries: NotRequired[dict[ResourceName, TcamUsage]]


class AsicReport(TypedDict):
    """Resource details by ASIC."""

    asics: dict[AsicId, Resources]


class DeviceReport(TypedDict):
    """Policy entries by hardware device ID."""

    devices: dict[HardwareId, dict[ResourceName, Usage]]


ShowPlatformHardwareFedSgaclResourceUsageResult = AsicReport | DeviceReport

_DEVICE = r"-+ SG-ACL Usage for Device ID (\d+) -+"
_ASIC = r"SGACL RESOURCE DETAILS ASIC :#(\d+)"
_USAGE = (
    rf"(.+? Entries)\s*:\s+(?P<max>{NUMBER})\s+(?P<used>{NUMBER})"
    rf"\s+(?P<percent_used>{NUMBER})(?:\s+(?P<state>{CELL}))?"
)
_THRESHOLDS = (
    rf"(.+? Config(?:uration|ured)?)\s*:\s+(?P<upper>{NUMBER})\s+(?P<lower>{NUMBER})"
)


def _resources(lines: Lines) -> Resources:
    lines.expect(r"=+")
    lines.expect(r"Percent\s+Thresholds")
    heading(lines, "Hardware Resource MAX Used Used Upper Lower")
    result = Resources(thresholds={}, entries={})
    while ":" in lines.next_line and not lines.next_line.startswith("SGACL RESOURCE"):
        if lines.next_line.partition(":")[0].rstrip().endswith(" Entries"):
            for row in column_rows(lines, _USAGE, [0, 28, 36, 46, 57]):
                usage = cast(Usage, values(row, "max", "used", "percent_used"))
                add(result["entries"], row[1], usage, row[0])
        else:
            for row in column_rows(lines, _THRESHOLDS, [0, 57, 67]):
                limits = cast(Thresholds, values(row, "upper", "lower"))
                add(result["thresholds"], row[1], limits, row[0])
    if not result["entries"] or not result["thresholds"]:
        raise ValueError(f"Incomplete hardware resources before: {lines.next_line}")
    if not lines.take(r"Total\s+Percent"):
        return result
    result["sgacl_tcam_entries"] = {}
    heading(lines, "SGACL TCAM Entries Used Used")
    pattern = rf"(.+?)\s*:\s+(?P<total_used>{NUMBER})\s+(?P<percent_used>{NUMBER})"
    for row in column_rows(lines, pattern, [0, 24, 34]):
        tcam = cast(TcamUsage, values(row, "total_used", "percent_used"))
        add(result["sgacl_tcam_entries"], row[1], tcam, row[0])
    return result


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform hardware fed (?P<mode>active|standby) "
        r"sgacl resource usage"
    ),
    doc_template="show platform hardware fed <mode> sgacl resource usage",
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform hardware fed switch (?P<switch>[^\s|]+) "
        r"sgacl resource usage"
    ),
    doc_template="show platform hardware fed switch <switch> sgacl resource usage",
)
class ShowPlatformHardwareFedSgaclResourceUsageParser(
    BaseParser[
        ShowPlatformHardwareFedSgaclResourceUsageResult,
        "ShowPlatformHardwareFedSgaclResourceUsageResultWithNulls",
    ]
):
    """Parse FED SGACL hardware resource usage."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareFedSgaclResourceUsageResult:
        """Read SGACL hardware resource usage."""
        lines = fed_lines(output)
        if lines.next_line.startswith("-"):
            devices: dict[str, dict[str, Usage]] = {}
            for device in table_rows(lines, _DEVICE):
                policy = lines.expect(
                    rf"(Policy Entries)\s*:\s*Used = (?P<used>{NUMBER}), "
                    rf"Max = (?P<max>{NUMBER})"
                )
                usage = cast(Usage, values(policy, "used", "max"))
                add(devices, device[1], {policy[1]: usage}, device[0])
            lines.finish()
            return {"devices": devices}
        asics: dict[str, Resources] = {}
        for header in table_rows(lines, _ASIC):
            add(asics, header[1], _resources(lines), header[0])
        lines.finish()
        return {"asics": asics}
