"""Parse IOS-XE FED access-security classification table usage."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_access import (
    AsicId,
    column_rows,
    fed_lines,
    heading,
    values,
)
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_access_security_table_usage import (  # noqa: E501
        ShowPlatformSoftwareFedAccessSecurityTableUsageResultWithNulls,
    )


Feature = Annotated[str, SchemaDoc("Classification feature.")]
Mask = Annotated[str, SchemaDoc("Classification mask.")]


class Usage(TypedDict, total=False):
    """Allocation counters for one ASIC."""

    maximum: int
    in_use: int
    total_allocated: int
    total_freed: int


class ShowPlatformSoftwareFedAccessSecurityTableUsageResult(TypedDict):
    """Usage by feature, mask and ASIC."""

    features: dict[Feature, dict[Mask, dict[AsicId, Usage]]]


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"access-security table usage"
    ),
    doc_template=(
        "show platform software fed switch <switch> access-security table usage"
    ),
)
class ShowPlatformSoftwareFedAccessSecurityTableUsageParser(
    BaseParser[
        ShowPlatformSoftwareFedAccessSecurityTableUsageResult,
        "ShowPlatformSoftwareFedAccessSecurityTableUsageResultWithNulls",
    ]
):
    """Parse FED access-security classification table usage."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareFedAccessSecurityTableUsageResult:
        """Read access-security classification table usage."""
        lines = fed_lines(output)
        lines.expect("Access Security Client Classification Table Usage details:")
        starts = heading(
            lines, "Feature Mask Asic# Maximum In-Use Total-Allocated Total-Freed"
        )
        result = ShowPlatformSoftwareFedAccessSecurityTableUsageResult(features={})
        pattern = (
            rf"(\S+)\s+(\S+)\s+(\d+)\s+(?P<maximum>{NUMBER})\s+(?P<in_use>{NUMBER})"
            rf"\s+(?P<total_allocated>{NUMBER})\s+(?P<total_freed>{NUMBER})"
        )
        for row in column_rows(lines, pattern, starts):
            asics = result["features"].setdefault(row[1], {}).setdefault(row[2], {})
            usage = cast(
                Usage,
                values(row, "maximum", "in_use", "total_allocated", "total_freed"),
            )
            add(asics, row[3], usage, row[0])
        lines.finish()
        return result
