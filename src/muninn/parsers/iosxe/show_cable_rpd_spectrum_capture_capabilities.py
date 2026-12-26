"""Parse IOS-XE RPD spectrum capture capabilities."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cable_rpd_spectrum_capture_capabilities import (
        ShowCableRpdSpectrumCaptureCapabilitiesResultWithNulls,
    )

SacIndex = Annotated[str, SchemaDoc("Spectrum analysis circuit index.")]


class Circuit(TypedDict, total=False):
    """Capture limits and supported modes for one circuit."""

    sac_description: str
    max_capture_span_hz: int
    minimum_capture_frequency_hz: int
    maximum_capture_frequency_hz: int
    supported_trigger_modes: list[str]
    supported_output_formats: list[str]
    supported_window_formats: list[str]
    supports_averaging: str
    supported_aggregation_methods: list[str]
    supports_spectrum_qualification: str
    max_num_bins: int
    min_num_bins: int
    min_repeat_period_us: int
    supported_trig_chan_types: list[str]
    pw_type: list[str]
    lowest_capture_port: int
    highest_capture_port: int
    supports_scanning_capture: str
    min_scanning_repeat_period_ms: int


class ShowCableRpdSpectrumCaptureCapabilitiesResult(TypedDict):
    """Spectrum analysis circuits on the selected RPD."""

    rpd_id: str
    num_sacs: NotRequired[int]
    sacs: dict[SacIndex, Circuit]


_LIMITS = {
    "MaxCaptureSpan": ("max_capture_span_hz", "Hz"),
    "MinimumCaptureFrequency": ("minimum_capture_frequency_hz", "Hz"),
    "MaximumCaptureFrequency": ("maximum_capture_frequency_hz", "Hz"),
    "MaxNumBins": ("max_num_bins", ""),
    "MinNumBins": ("min_num_bins", ""),
    "MinRepeatPeriod": ("min_repeat_period_us", "us"),
    "LowestCapturePort": ("lowest_capture_port", ""),
    "HighestCapturePort": ("highest_capture_port", ""),
    "MinScanningRepeatPeriod": ("min_scanning_repeat_period_ms", "ms"),
}
_LISTS = {
    "SupportedTriggerModes": "supported_trigger_modes",
    "SupportedOutputFormats": "supported_output_formats",
    "SupportedWindowFormats": "supported_window_formats",
    "SupportedAggregationMethods": "supported_aggregation_methods",
    "SupportedTrigChanTypes": "supported_trig_chan_types",
    "PwType": "pw_type",
}
_TEXT = {
    "SacDescription": "sac_description",
    "SupportsAveraging": "supports_averaging",
    "SupportsSpectrumQualification": "supports_spectrum_qualification",
    "SupportsScanningCapture": "supports_scanning_capture",
}


_LABELS = _LIMITS.keys() | _LISTS.keys() | _TEXT.keys()


def _circuit(lines: Lines) -> Circuit:
    fields: dict[str, object] = {}
    seen: set[str] = set()
    while row := lines.take(r"(?!SacIndex\b)(\w+)\s*:\s*(.+)"):
        label, value = row.groups()
        if label in seen or label not in _LABELS:
            raise ValueError(f"Unexpected capability: {row[0]}")
        seen.add(label)
        if is_placeholder(value):
            continue
        if label in _LIMITS:
            key, unit = _LIMITS[label]
            if not (limit := re.fullmatch(rf"{NUMBER}\s*{unit}", value)):
                raise ValueError(f"Invalid capture limit: {row[0]}")
            if limit[1]:
                fields[key] = int(limit[1])
        elif label in _LISTS:
            if not re.fullmatch(r"\|(?:[^|]+\|)+", value):
                raise ValueError(f"Invalid capability list: {row[0]}")
            fields[_LISTS[label]] = value.strip("|").split("|")
        else:
            fields[_TEXT[label]] = value
    return cast(Circuit, fields)


@register(
    OS.CISCO_IOSXE,
    r"show cable rpd (?P<rpd>[^\s|]+) spectrum-capture-capabilities",
    doc_template="show cable rpd <rpd> spectrum-capture-capabilities",
)
class ShowCableRpdSpectrumCaptureCapabilitiesParser(
    BaseParser[
        ShowCableRpdSpectrumCaptureCapabilitiesResult,
        "ShowCableRpdSpectrumCaptureCapabilitiesResultWithNulls",
    ]
):
    """Parse spectrum capture capabilities by circuit index."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowCableRpdSpectrumCaptureCapabilitiesResult:
        """Preserve the reported count and units for each limit."""
        lines = Lines(output, r"show cable rpd \S+ spectrum-capture-capabilities")
        lines.take(r"-+")
        result = ShowCableRpdSpectrumCaptureCapabilitiesResult(
            rpd_id=lines.expect(r"RPD ID\s*:\s*(\S+)")[1], sacs={}
        )
        if (count := lines.number(r"NumSacs\s*:\s*(.+)")) is not None:
            result["num_sacs"] = count
        while lines.rows:
            index = lines.expect(r"SacIndex\s*:\s*(\d+)")
            add(result["sacs"], index[1], _circuit(lines), index[0])
        if not result["sacs"]:
            raise ValueError("Missing spectrum analysis circuits")
        return result
