"""Parse NX-OS 'show icam scale multicast-routing' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import insert
from ._routing import MISSING, present
from ._tables import NUMBER, raw_lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_icam_scale_multicast_routing import (
        ShowIcamScaleMulticastRoutingResultWithNulls,
    )


FeatureName = Annotated[str, SchemaDoc("Multicast scale feature.")]
VdcId = Annotated[str, SchemaDoc("Virtual device context ID.")]
Level = Annotated[str, SchemaDoc("Threshold severity.")]


class Threshold(TypedDict, total=False):
    """Threshold and its configuration source."""

    percent: int
    source: str


class Scale(TypedDict, total=False):
    """Usage and polling data."""

    verified_scale: int
    config_scale: int
    current_scale: int
    current_utilization: float
    threshold_exceeded: str
    polled_timestamp: str


class Feature(Scale, total=False):
    """Scale across all contexts and per VDC."""

    vdcs: dict[VdcId, Scale]


class ShowIcamScaleMulticastRoutingResult(TypedDict):
    """Multicast routing limits and thresholds."""

    thresholds: dict[Level, Threshold]
    timezone: str
    features: dict[FeatureName, Feature]


_HEADERS = {
    "Retrieving data. This may take some time ...",
    "Scale Limits for Multicast Routing",
    "Feature Verified Config Cur Cur Threshold Polled",
    "Scale Scale Scale Util Exceeded Timestamp",
}
_ROW = re.compile(
    rf"(.+?) ({NUMBER}) ({NUMBER}) ({NUMBER}) (\d+\.\d+|{NUMBER}) "
    rf"(\S+|{MISSING}) (\d{{4}}-\d\d-\d\d \d\d:\d\d:\d\d|{MISSING})"
)


def _scale(row: re.Match[str], entry: Scale) -> None:
    if present(row[2]):
        entry["verified_scale"] = int(row[2])
    if present(row[3]):
        entry["config_scale"] = int(row[3])
    if present(row[4]):
        entry["current_scale"] = int(row[4])
    if present(row[5]):
        entry["current_utilization"] = float(row[5])
    if present(row[6]):
        entry["threshold_exceeded"] = row[6]
    if present(row[7]):
        entry["polled_timestamp"] = row[7]


def _scale_row(raw: str) -> re.Match[str]:
    if row := _ROW.fullmatch(" ".join(raw.split())):
        return row
    # Columns are right-aligned below the two-line scale heading.
    starts = (0, 26, 36, 46, 56, 64, 76)
    cells = [
        raw[a:b].strip() or "-"
        for a, b in zip(starts, [*starts[1:], None], strict=True)
    ]
    if (
        len(raw) > starts[2]
        and cells[0] != "-"
        and (row := _ROW.fullmatch(" ".join(cells)))
    ):
        return row
    raise ValueError(f"Invalid scale row: {raw}")


def _features(rows: list[str]) -> dict[str, Feature]:
    features: dict[str, Feature] = {}
    feature = None
    for line in rows:
        row = _scale_row(line)
        if vdc := re.fullmatch(r"\(VDC:(\d+)\)", row[1]):
            if feature is None:
                raise ValueError(f"No feature for VDC: {line}")
            scale = Scale()
            _scale(row, scale)
            insert(feature.setdefault("vdcs", {}), vdc[1], scale, line)
        else:
            feature = Feature()
            _scale(row, feature)
            insert(features, row[1], feature, line)
    if not features:
        raise ValueError("Missing multicast scale data")
    return features


@register(OS.CISCO_NXOS, "show icam scale multicast-routing")
class ShowIcamScaleMulticastRoutingParser(
    BaseParser[
        ShowIcamScaleMulticastRoutingResult,
        "ShowIcamScaleMulticastRoutingResultWithNulls",
    ]
):
    """Parse show icam scale multicast-routing on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIcamScaleMulticastRoutingResult:
        """Read the CLI output."""
        thresholds: dict[str, Threshold] = {}
        timezone = None
        rows = []
        for raw in raw_lines(output):
            line = " ".join(raw.split())
            if (
                line in _HEADERS
                or SEPARATOR_DASH_RE.fullmatch(line)
                or re.fullmatch("=+", line)
            ):
                continue
            if match := re.fullmatch(
                rf"(\S+) Threshold = ({NUMBER}) percent \((.+)\) \|", line
            ):
                threshold = Threshold()
                if present(match[2]):
                    threshold["percent"] = int(match[2])
                if present(match[3]):
                    threshold["source"] = match[3]
                insert(thresholds, match[1], threshold, line)
            elif match := re.fullmatch(r"All timestamps are in (\S+) \|", line):
                if timezone:
                    raise ValueError(f"Duplicate timezone: {line}")
                timezone = match[1]
            else:
                rows.append(raw)
        if not timezone or not thresholds:
            raise ValueError("Missing threshold or timestamp information")
        return {
            "thresholds": thresholds,
            "timezone": timezone,
            "features": _features(rows),
        }
