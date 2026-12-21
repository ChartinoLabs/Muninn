"""Parse IOS-XR `show lldp traffic`."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_lldp_traffic import (
        ShowLldpTrafficResultWithNulls,
    )


class ShowLldpTrafficResult(TypedDict, total=False):
    """LLDP traffic counters."""

    frames_out: int
    frames_in: int
    entries_aged: int
    frames_received_in_error: int
    frames_out_error: int
    frames_discarded: int
    tlvs_discarded: int
    tlvs_unrecognized: int
    tlvs_accepted: int
    last_clear_seconds: int
    last_clear: str


@register(
    OS.CISCO_IOSXR,
    r"show lldp traffic(?: interface (?P<interface>[a-zA-Z-]+ ?\d\S*))?",
    doc_template="show lldp traffic [interface <interface>]",
)
class ShowLldpTrafficParser(
    BaseParser[ShowLldpTrafficResult, "ShowLldpTrafficResultWithNulls"]
):
    """Parse show lldp traffic."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    @classmethod
    def parse(cls, output: str) -> ShowLldpTrafficResult:
        """Extract lldp traffic data."""
        counters: dict[str, int | str] = {}
        for raw in output.splitlines():
            label, _, value = raw.strip().partition(":")
            if value.strip() in {"", "-", "N/A", "None"}:
                continue
            if label == "Last Clear":
                if value.endswith(" seconds"):
                    counters["last_clear_seconds"] = int(value.removesuffix(" seconds"))
                else:
                    counters["last_clear"] = value.strip()
            elif label.startswith("Total "):
                key = label[6:].lower().replace(" ", "_")
                if key in ShowLldpTrafficResult.__annotations__:
                    counters[key] = int(value)
        if not counters:
            raise ValueError("No LLDP counters")
        return cast(ShowLldpTrafficResult, counters)
