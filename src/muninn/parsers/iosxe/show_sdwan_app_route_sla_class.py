"""Parser for 'show sdwan app-route sla-class' on IOS-XE."""

from collections import deque
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._sdwan import (
    SlaIndex,
    insert,
    read_cells,
    read_field,
    read_heading,
    read_properties,
    read_row,
    read_rows,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_app_route_sla_class import (
        ShowSdwanAppRouteSlaClassResultWithNulls,
    )


class SlaClass(TypedDict):
    """SLA thresholds, probe class, and fallback selection."""

    name: NotRequired[str]
    loss: NotRequired[int]
    latency: NotRequired[int]
    jitter: NotRequired[int]
    app_probe_class_id: NotRequired[int]
    app_probe_class: NotRequired[str]
    fallback_best_tunnel: NotRequired[str]


class ShowSdwanAppRouteSlaClassResult(TypedDict):
    """Application route SLA classes by index."""

    sla_classes: dict[SlaIndex, SlaClass]


_FIELDS = {
    "name": "token",
    "loss": "number",
    "latency": "number",
    "jitter": "number",
    "app-probe-class-id": "number",
    "app-probe-class": "token",
    "fallback-best-tunnel": "token",
}


def _table_entry(rows: deque[str], heading: str) -> tuple[str, dict[str, object]]:
    line = rows[0]
    loss = heading.index("LOSS")
    # A full-width name can touch the loss value or push it to the next line.
    if len(line) >= loss and len(line.split()) == 2 and len(rows) > 1:
        rows.popleft()
        rows[0] = line + " " + rows[0]
    elif (
        len(line.split()) == len(_FIELDS)
        and len(line) > loss
        and " " not in line[loss - 1 : loss + 1]
    ):
        rows[0] = line[:loss] + " " + line[loss:]
    row = read_row(rows, r"(\d+)\s+(?P<cells>.+)")
    return row[1], read_cells(row, heading, _FIELDS)


@register(
    OS.CISCO_IOSXE,
    r"show sdwan app-route sla-class name (?P<name>[^|\s]+)",
    doc_template="show sdwan app-route sla-class name <name>",
)
@register(OS.CISCO_IOSXE, "show sdwan app-route sla-class")
class ShowSdwanAppRouteSlaClassParser(
    BaseParser[
        ShowSdwanAppRouteSlaClassResult, "ShowSdwanAppRouteSlaClassResultWithNulls"
    ]
):
    """Read app-route sla-class output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppRouteSlaClassResult:
        """Parse app-route sla-class records."""
        rows = read_rows(output, r"sdwan app-route sla-class(?: name \S+)?")
        result = ShowSdwanAppRouteSlaClassResult(sla_classes={})
        heading = ""
        # Some releases print the APP PROBE CLASS ID heading on two lines.
        if rows and rows[0] == "APP PROBE":
            rows.popleft()
        if rows and rows[0].startswith("INDEX"):
            heading = read_heading(
                rows,
                "INDEX NAME LOSS LATENCY JITTER CLASS ID APP PROBE CLASS "
                "FALLBACK BEST TUNNEL",
            )
        while rows:
            line = rows[0]
            if heading:
                index, fields = _table_entry(rows, heading)
            else:
                index = read_field(rows, "app-route sla-class", r"\d+")
                fields = read_properties(rows, _FIELDS)
            insert(result["sla_classes"], index, cast(SlaClass, fields), line)
        if not result["sla_classes"]:
            raise ValueError("No SLA classes found")
        return result
