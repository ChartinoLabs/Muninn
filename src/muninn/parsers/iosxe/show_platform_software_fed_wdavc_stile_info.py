"""Parse IOS-XE WDAVC STILE control plane statistics."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import report, table
from ._fields import add
from ._qfp_fields import flag
from ._security import NUMBER
from ._timing import Fields, read_field

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_wdavc_stile_info import (
        ShowPlatformSoftwareFedWdavcStileInfoResultWithNulls,
    )

Counter = Annotated[str, SchemaDoc("STILE counter name.")]


class ShowPlatformSoftwareFedWdavcStileInfoResult(TypedDict, total=False):
    """STILE activation, request queue state, and event counters."""

    is_dp_activated: bool | str
    msg_id: str
    maximum_number_of_flows: int
    current_number_of_graphs: int
    requests_queue_state: str
    number_of_requests_in_queue: int
    max_number_of_requests_in_queue: int
    counters: dict[Counter, int]


_FIELDS: Fields = {
    "Is DP activated": ("is_dp_activated", flag),
    "MSG ID": ("msg_id", str),
    "Maximum number of flows": ("maximum_number_of_flows", int),
    "Current number of graphs": ("current_number_of_graphs", int),
    "Requests queue state": ("requests_queue_state", str),
    "Number of requests in queue": ("number_of_requests_in_queue", int),
    "Max number of requests in queue (TBD)": ("max_number_of_requests_in_queue", int),
}


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) wdavc "
    r"function wdavc_stile_cp_show_info_ui",
    doc_template=(
        "show platform software fed switch <switch> wdavc function "
        "wdavc_stile_cp_show_info_ui"
    ),
)
class ShowPlatformSoftwareFedWdavcStileInfoParser(
    BaseParser[
        ShowPlatformSoftwareFedWdavcStileInfoResult,
        "ShowPlatformSoftwareFedWdavcStileInfoResultWithNulls",
    ]
):
    """Parse WDAVC STILE control plane statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedWdavcStileInfoResult:
        """Read WDAVC STILE control plane statistics."""
        lines = report(output)
        fields: dict[str, object] = {}
        while lines.rows and lines.next_line != "Counters:":
            read_field(fields, _FIELDS, lines.rows.popleft())
        if not lines.rows and fields:
            return cast(ShowPlatformSoftwareFedWdavcStileInfoResult, fields)
        lines.expect("Counters:")
        counters: dict[str, int] = {}
        for row in table(lines, rf"(\w+)\s*:\s*{NUMBER}"):
            if row[2]:
                add(counters, row[1], int(row[2]), row[0])
        fields["counters"] = counters
        return cast(ShowPlatformSoftwareFedWdavcStileInfoResult, fields)
