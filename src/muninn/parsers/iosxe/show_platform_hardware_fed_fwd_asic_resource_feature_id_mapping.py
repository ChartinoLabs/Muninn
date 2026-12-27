"""Parse IOS-XE FED feature ID mappings."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    TypedDict,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_asic import MODE, SWITCH, rows, table
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    is_placeholder,
)
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_resource_feature_id_mapping import (  # noqa: E501
        ShowFedAsicFeatureIdMappingResultWithNulls,
    )


FeatureId = Annotated[str, SchemaDoc("Feature ID.")]


class ShowFedAsicFeatureIdMappingResult(TypedDict):
    """Feature names by ID."""

    features: dict[FeatureId, str]


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"fwd-asic resource feature-id-mapping",
    doc_template=(
        "show platform hardware fed switch <switch> fwd-asic resource "
        "feature-id-mapping"
    ),
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"fwd-asic resource feature-id-mapping",
    doc_template=(
        "show platform hardware fed <mode> fwd-asic resource feature-id-mapping"
    ),
)
class ShowFedAsicFeatureIdMappingParser(
    BaseParser[
        ShowFedAsicFeatureIdMappingResult, "ShowFedAsicFeatureIdMappingResultWithNulls"
    ]
):
    """Parse FED feature ID mappings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowFedAsicFeatureIdMappingResult:
        """Read feature ID mappings."""
        lines = Lines.from_rows(rows(output))
        lines.expect("Feature ID to Feature Name mapping")
        features: dict[str, str] = {}
        for line in table(list(lines.rows), "Feature ID Feature Name"):
            match = re.fullmatch(rf"(\d+)\s+({CELL})", line)
            if not match:
                raise ValueError(f"Invalid feature mapping: {line}")
            add(features, match[1], match[2], line)
        return {
            "features": {k: v for k, v in features.items() if not is_placeholder(v)}
        }
