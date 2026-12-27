"""Parse IOS-XE FED resource allocations per feature."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    TypedDict,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_asic import MODE, SWITCH, Asic, rows, table
from muninn.parsers.iosxe._fields import (
    add,
    blocks,
    counter_value,
    is_placeholder,
)
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_resource_utilization_feature import (  # noqa: E501
        ShowFedAsicResourceUtilizationFeatureResultWithNulls,
    )


FeatureId = Annotated[str, SchemaDoc("Feature ID.")]
Resource = Annotated[str, SchemaDoc("Resource name.")]


class Allocation(TypedDict):
    """Resource counts allocated to a feature."""

    feature: NotRequired[str]
    allocated: dict[Resource, int]


class ShowFedAsicResourceUtilizationFeatureResult(TypedDict):
    """Feature allocations by feature ID and ASIC."""

    features: dict[FeatureId, dict[Asic, Allocation]]


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"fwd-asic resource utilization feature (?P<feature_id>\d+)",
    doc_template=(
        "show platform hardware fed switch <switch> fwd-asic resource "
        "utilization feature <feature-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"fwd-asic resource utilization feature (?P<feature_id>\d+)",
    doc_template=(
        "show platform hardware fed <mode> fwd-asic resource utilization "
        "feature <feature-id>"
    ),
)
class ShowFedAsicResourceUtilizationFeatureParser(
    BaseParser[
        ShowFedAsicResourceUtilizationFeatureResult,
        "ShowFedAsicResourceUtilizationFeatureResultWithNulls",
    ]
):
    """Parse FED resource allocations per feature."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowFedAsicResourceUtilizationFeatureResult:
        """Read resource allocations per feature."""
        features: dict[str, dict[str, Allocation]] = {}
        for header, body in blocks(
            rows(output), r"Feature-id:\s*(\d+)\s+Asic:\s*(\d+)"
        ):
            lines = Lines.from_rows(body)
            name = lines.expect(r"Allocated Resources for the Feature:\s*(.+)")
            counts: dict[str, int | None] = {}
            for line in table(list(lines.rows), "Resource Name Allocated"):
                row = re.fullmatch(rf"(\S+)\s+({NUMBER})", line)
                if not row:
                    raise ValueError(f"Invalid resource: {line}")
                add(counts, row[1], counter_value(row[2], line), line)
            section = Allocation(
                allocated={k: v for k, v in counts.items() if v is not None}
            )
            if not is_placeholder(name[1]):
                section["feature"] = name[1]
            add(features.setdefault(header[1], {}), header[2], section, header[0])
        if not features:
            raise ValueError("Missing feature allocations")
        return {"features": features}
