"""Parse 'show band-select' on Cisco AireOS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import Field, lines, quantity, settings
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_band_select import ShowBandSelectResultWithNulls


class ShowBandSelectResult(TypedDict, total=False):
    """Band selection settings."""

    band_select_probe_response: str
    cycle_count: int
    cycle_threshold_milliseconds: int
    age_out_suppression_seconds: int
    age_out_dual_band_seconds: int
    client_rssi_dbm: int
    client_mid_rssi_dbm: int


_LABELS: dict[str, Field] = {
    "Band Select Probe Response": "band_select_probe_response",
    "Cycle Count": ("cycle_count", quantity("cycles")),
    "Cycle Threshold": ("cycle_threshold_milliseconds", quantity("milliseconds")),
    "Age Out Suppression": ("age_out_suppression_seconds", quantity("seconds")),
    "Age Out Dual Band": ("age_out_dual_band_seconds", quantity("seconds")),
    "Client RSSI": ("client_rssi_dbm", quantity("dBm")),
    "Client Mid RSSI": ("client_mid_rssi_dbm", quantity("dBm")),
}


@register(OS.CISCO_AIREOS, "show band-select")
class ShowBandSelectParser(
    BaseParser[ShowBandSelectResult, "ShowBandSelectResultWithNulls"]
):
    """Parse 'show band-select'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowBandSelectResult:
        """Read the reported band selection settings."""
        result = settings(lines(output), _LABELS)
        if not result:
            raise ValueError("No band selection settings")
        return cast(ShowBandSelectResult, result)
