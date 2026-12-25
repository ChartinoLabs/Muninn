"""Parse IOS-XE 'show ptp parent' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._timing import Fields, add, blocks, lines, read_field

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ptp_parent import ShowPtpParentResultWithNulls


class ParentClock(TypedDict):
    """Identity and observations of the parent clock."""

    clock_identity: NotRequired[str]
    port_number: NotRequired[int]
    observed_offset_log_variance: NotRequired[int]
    observed_clock_phase_change_rate: NotRequired[int]


class GrandmasterQuality(TypedDict):
    """Quality and priorities of the grandmaster."""

    clock_class: NotRequired[int]
    accuracy: NotRequired[str]
    offset_log_variance: NotRequired[int]
    priority1: NotRequired[int]
    priority2: NotRequired[int]


class GrandmasterClock(TypedDict):
    """Grandmaster clock identity and quality."""

    clock_identity: NotRequired[str]
    clock_quality: NotRequired[GrandmasterQuality]


class ShowPtpParentResult(TypedDict):
    """PTP parent and grandmaster properties."""

    parent_clock: NotRequired[ParentClock]
    grandmaster_clock: NotRequired[GrandmasterClock]


_PARENT: Fields = {
    "Parent Clock Identity": ("clock_identity", str),
    "Parent Port Number": ("port_number", int),
    "Observed Parent Offset (log variance)": ("observed_offset_log_variance", int),
    "Observed Parent Clock Phase Change Rate": (
        "observed_clock_phase_change_rate",
        int,
    ),
}
_QUALITY: Fields = {
    "Class": ("clock_class", int),
    "Accuracy": ("accuracy", str),
    "Offset (log variance)": ("offset_log_variance", int),
    "Priority1": ("priority1", int),
    "Priority2": ("priority2", int),
}


def _grandmaster(body: list[str]) -> dict[str, object]:
    clock: dict[str, object] = {}
    quality: dict[str, object] | None = None
    for line in body:
        if line == "Grandmaster Clock Quality:" and quality is None:
            quality = {}
        elif quality is not None:
            read_field(quality, _QUALITY, line)
        else:
            read_field(
                clock, {"Grandmaster Clock Identity": ("clock_identity", str)}, line
            )
    if quality:
        clock["clock_quality"] = quality
    return clock


@register(OS.CISCO_IOSXE, "show ptp parent")
class ShowPtpParentParser(
    BaseParser[ShowPtpParentResult, "ShowPtpParentResultWithNulls"]
):
    """Parse show ptp parent."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowPtpParentResult:
        """Read the reported ptp parent data."""
        rows = lines(output, cls.command)
        if rows and rows[0] == "PTP PARENT PROPERTIES":
            rows.pop(0)
        result: dict[str, object] = {}
        for header, body in blocks(rows, r"(Parent|Grandmaster) Clock:"):
            entry: dict[str, object] = {}
            if header[1] == "Parent":
                for line in body:
                    read_field(entry, _PARENT, line)
            else:
                entry = _grandmaster(body)
            if entry:
                add(result, header[1].lower() + "_clock", entry, header[0])
        if not result:
            raise ValueError("Missing PTP parent properties")
        return cast(ShowPtpParentResult, result)
