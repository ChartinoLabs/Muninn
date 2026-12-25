"""Parse IOS-XE 'show ptp time-property' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._timing import Fields, flag, lines, quantity, read_field

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ptp_time_property import (
        ShowPtpTimePropertyResultWithNulls,
    )


class ShowPtpTimePropertyResult(TypedDict):
    """Time properties advertised by the PTP clock."""

    current_utc_offset_valid: NotRequired[bool]
    current_utc_offset: NotRequired[int]
    leap_59: NotRequired[bool]
    leap_61: NotRequired[bool]
    time_traceable: NotRequired[bool]
    frequency_traceable: NotRequired[bool]
    ptp_timescale: NotRequired[bool]
    time_source: NotRequired[str]
    time_property_persistence_seconds: NotRequired[int]


_FIELDS: Fields = {
    "Current UTC offset valid": ("current_utc_offset_valid", flag),
    "Current UTC offset": ("current_utc_offset", int),
    "Leap 59": ("leap_59", flag),
    "Leap 61": ("leap_61", flag),
    "Time Traceable": ("time_traceable", flag),
    "Frequency Traceable": ("frequency_traceable", flag),
    "PTP Timescale": ("ptp_timescale", flag),
    "Time Source": ("time_source", str),
    "Time Property Persistence": (
        "time_property_persistence_seconds",
        quantity("seconds"),
    ),
}


@register(OS.CISCO_IOSXE, "show ptp time-property")
class ShowPtpTimePropertyParser(
    BaseParser[ShowPtpTimePropertyResult, "ShowPtpTimePropertyResultWithNulls"]
):
    """Parse show ptp time-property."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowPtpTimePropertyResult:
        """Read the reported ptp time-property data."""
        entry: dict[str, object] = {}
        for line in lines(output, cls.command):
            if line != "PTP CLOCK TIME PROPERTY":
                read_field(entry, _FIELDS, line)
        if not entry:
            raise ValueError("Missing PTP time properties")
        return cast(ShowPtpTimePropertyResult, entry)
