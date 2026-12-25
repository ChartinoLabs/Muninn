"""Parse IOS-XE show device-tracking features output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import NUMBER, present, report_lines
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_device_tracking_features import (
        ShowDeviceTrackingFeaturesResultWithNulls,
    )


FeatureName = Annotated[str, SchemaDoc("Feature name.")]


class Feature(TypedDict, total=False):
    """One device tracking feature."""

    priority: int
    state: str


class ShowDeviceTrackingFeaturesResult(TypedDict):
    """Priorities and states by feature name."""

    features: dict[FeatureName, Feature]


def _feature_row(lines: Lines, header: str) -> re.Match[str]:
    width = header.index("priority")
    state = header.index("state")
    if lines.next_line[width:state] == " " * (state - width):
        lines.rows[0] = lines.next_line[:width] + " - " + lines.next_line[state:]
    columns = rf"({NUMBER})(?:\s+(\S+))?"
    if row := lines.take(r"(.+?)\s+" + columns):
        return row
    if len(lines.rows) > 1 and re.fullmatch(columns, lines.rows[1]):
        name = lines.rows.popleft()
        lines.rows[0] = name + " " + lines.next_line
        return lines.expect(r"(.+?)\s+" + columns)
    return lines.expect(rf"(.{{{width},}}?)" + columns)


@register(OS.CISCO_IOSXE, "show device-tracking features")
class ShowDeviceTrackingFeaturesParser(
    BaseParser[
        ShowDeviceTrackingFeaturesResult, "ShowDeviceTrackingFeaturesResultWithNulls"
    ]
):
    """Parse show device-tracking features."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDeviceTrackingFeaturesResult:
        """Read the CLI output."""
        lines = report_lines(output, cls.command)
        header = lines.expect(r"Feature name\s+priority\s+state")
        features: dict[str, Feature] = {}
        while lines.next_line:
            row = _feature_row(lines, header[0])
            if row[1] in features:
                raise ValueError(f"Duplicate feature: {row[0]}")
            entry = Feature()
            if row[2].isdecimal():
                entry["priority"] = int(row[2])
            if present(row[3]):
                entry["state"] = row[3]
            features[row[1]] = entry
        if not features:
            raise ValueError("No device tracking features")
        return ShowDeviceTrackingFeaturesResult(features=features)
