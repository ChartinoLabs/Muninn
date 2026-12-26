"""Parse show capability feature routing on IOS and IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_capability_feature_routing import (
        ShowCapabilityFeatureRoutingResultWithNulls,
    )

FeatureName = Annotated[str, SchemaDoc("Routing feature name.")]


class ShowCapabilityFeatureRoutingResult(TypedDict):
    """State by routing feature."""

    features: dict[FeatureName, str]


@register(OS.CISCO_IOS, "show capability feature routing")
@register(OS.CISCO_IOSXE, "show capability feature routing")
class ShowCapabilityFeatureRoutingParser(
    BaseParser[
        ShowCapabilityFeatureRoutingResult,
        "ShowCapabilityFeatureRoutingResultWithNulls",
    ]
):
    """Parse show capability feature routing on IOS and IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowCapabilityFeatureRoutingResult:
        """Read feature names and their reported states."""
        lines = Lines(output, cls.command)
        lines.expect("Displaying capability information for all available features:")
        features: dict[str, str] = {}
        while lines.rows:
            row = lines.expect(r"([^:]+):\s*(.+)")
            add(features, row[1], row[2], row[0])
        if not features:
            raise ValueError("No routing features")
        return {"features": features}
