"""Parse IOS-XE SDM feature utilization."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import Asic, column_row, report
from ._fields import add
from ._security import NUMBER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_sdm_feature import (
        ShowPlatformSoftwareFedSdmFeatureResultWithNulls,
    )

Feature = Annotated[str, SchemaDoc("SDM feature name.")]
Slice = Annotated[str, SchemaDoc("ASIC slice number.")]


class Usage(TypedDict, total=False):
    """Resource allocation for one ASIC slice."""

    reserved: int
    used: int
    used_percent: int
    max: int
    alloc_fail: int
    capped_max: int


class ShowPlatformSoftwareFedSdmFeatureResult(TypedDict):
    """Utilization by feature, ASIC, and slice."""

    features: dict[Feature, dict[Asic, dict[Slice, Usage]]]


_TITLE = "NPI SDM Feature Table Entries"
_COLUMNS = (
    r"Feature Name\s+Reserved\s+Used\s+%Used\s+Max\s+AllocFail"
    r"\s+Capped Max\s+Asic\s+Slice"
)
_COUNTERS = ("reserved", "used", "used_percent", "max", "alloc_fail", "capped_max")
_ROW = r"(.+?)" + rf"\s+{NUMBER}" * 6 + r"\s+(\d+)\s+(\d+)"


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) sdm feature",
    doc_template="show platform software fed switch <switch> sdm feature",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) sdm feature",
    doc_template="show platform software fed <mode> sdm feature",
)
class ShowPlatformSoftwareFedSdmFeatureParser(
    BaseParser[
        ShowPlatformSoftwareFedSdmFeatureResult,
        "ShowPlatformSoftwareFedSdmFeatureResultWithNulls",
    ]
):
    """Parse SDM feature utilization."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSdmFeatureResult:
        """Read SDM feature utilization."""
        lines = report(output)
        result = ShowPlatformSoftwareFedSdmFeatureResult(features={})
        lines.expect(_TITLE)
        while True:
            header = lines.expect(_COLUMNS)[0]
            starts = tuple(
                header.index(label)
                for label in (
                    "Reserved",
                    "Used",
                    "%Used",
                    "Max",
                    "AllocFail",
                    "Capped Max",
                    "Asic",
                    "Slice",
                )
            )
            while lines.rows and lines.next_line != _TITLE:
                row = column_row(lines, _ROW, starts)
                counters = zip(_COUNTERS, row.groups()[1:7], strict=True)
                usage = cast(
                    Usage,
                    {key: int(value) for key, value in counters if value is not None},
                )
                by_asic = result["features"].setdefault(row[1], {})
                add(by_asic.setdefault(row[8], {}), row[9], usage, row[0])
            if not lines.take(_TITLE):
                break
        if not result["features"]:
            raise ValueError("Missing SDM features")
        return result
