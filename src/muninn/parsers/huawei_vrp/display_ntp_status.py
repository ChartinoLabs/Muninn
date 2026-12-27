"""Parse Huawei VRP 'display ntp status' output."""

import re
from typing import TYPE_CHECKING, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import fields, lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_ntp_status import (
        DisplayNtpStatusResultWithNulls,
    )


class DisplayNtpStatusResult(TypedDict, total=False):
    """Clock synchronization and timing measurements."""

    clock_status: Required[str]
    clock_stratum: int
    reference_clock_id: str
    nominal_frequency_hz: float
    actual_frequency_hz: float
    clock_precision: str
    clock_offset_ms: float
    root_delay_ms: float
    root_dispersion_ms: float
    peer_dispersion_ms: float
    reference_time: str
    synchronization_state: str


_LABELS = {
    "clock status": "clock_status",
    "clock stratum": "clock_stratum",
    "reference clock ID": "reference_clock_id",
    "nominal frequency": "nominal_frequency_hz",
    "actual frequency": "actual_frequency_hz",
    "clock precision": "clock_precision",
    "clock offset": "clock_offset_ms",
    "root delay": "root_delay_ms",
    "root dispersion": "root_dispersion_ms",
    "peer dispersion": "peer_dispersion_ms",
    "reference time": "reference_time",
    "synchronization state": "synchronization_state",
}


@register(OS.HUAWEI_VRP, "display ntp status")
class DisplayNtpStatusParser(
    BaseParser[DisplayNtpStatusResult, "DisplayNtpStatusResultWithNulls"]
):
    """Parse 'display ntp status'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> DisplayNtpStatusResult:
        """Read the reported ntp status data."""
        values = fields(lines(output), _LABELS, numbers=("clock_stratum",))
        result: dict[str, str | float] = {}
        for key, value in values.items():
            if key.endswith(("_hz", "_ms")):
                unit = "Hz" if key.endswith("_hz") else "ms"
                if not populated(str(value).removesuffix(unit).strip()):
                    continue
                match = re.fullmatch(rf"([+-]?\d+(?:\.\d+)?)\s+{unit}", str(value))
                if not match:
                    raise ValueError(f"Invalid NTP measurement: {key} {value}")
                result[key] = float(match[1])
            else:
                result[key] = value
        if "clock_status" not in result:
            raise ValueError("Missing NTP status")
        return cast(DisplayNtpStatusResult, result)
