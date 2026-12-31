"""Parse OneAccess OneOS 'show isdn status all' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._isdn_lines import LineStatus, line_status
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    COUNT,
    blocks,
    cells,
    insert,
    lines,
    port,
    present,
    require,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_isdn_status_all import (
        ShowIsdnStatusAllResultWithNulls,
    )

CallId = Annotated[str, SchemaDoc("ISDN call ID.")]


class Call(TypedDict):
    """Call signaling details."""

    application: NotRequired[str]
    bearer_capability: NotRequired[str]
    call_type: NotRequired[str]
    b_channel: NotRequired[int]
    call_reference: NotRequired[str]
    state: NotRequired[str]


class Line(TypedDict):
    """Layer status and calls for one ISDN line."""

    status: NotRequired[LineStatus]
    active_calls: NotRequired[int]
    calls: NotRequired[dict[CallId, Call]]


class ShowIsdnStatusAllResult(TypedDict):
    """ISDN line status and active calls."""

    lines: dict[InterfaceName, Line]


_CALL = (
    r"-> App=(\S+)\s*, BC=\[(.+)\], type=\s*(\S+)\s*, BChan=\s*(\S+)\s*, "
    r"call-ref=\s*(\S+)\s*, call-id=\s*(\d+), (.+)\."
)


def _calls(entry: Line, rows: list[str]) -> None:
    entry["calls"] = {}
    if rows[0] == "no active call":
        if len(rows) > 1:
            raise ValueError(f"Unexpected call row: {rows[1]}")
        return
    count = require(rf"active call\s+({COUNT})", rows[0])[1]
    if present(count):
        entry["active_calls"] = int(count)
    for row in rows[1:]:
        m = require(_CALL, row)
        call = cells(
            row,
            (
                "application",
                "bearer_capability",
                "call_type",
                "b_channel",
                "call_reference",
                "state",
            ),
            (*m.groups()[:5], m[7]),
            {"b_channel": int},
        )
        insert(entry["calls"], m[6], cast(Call, call), row)


@register(OS.ONEACCESS_ONEOS, "show isdn status all")
class ShowIsdnStatusAllParser(
    BaseParser[ShowIsdnStatusAllResult, "ShowIsdnStatusAllResultWithNulls"]
):
    """Parse 'show isdn status all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.CONNECTIVITY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIsdnStatusAllResult:
        """Read ISDN line status and active calls."""
        result = ShowIsdnStatusAllResult(lines={})
        for head, rows in blocks(lines(output, cls.command), r"isdn line\s+(\d+/\d+)"):
            index = (
                rows.index("-layer 3 status")
                if "-layer 3 status" in rows
                else len(rows)
            )
            status = line_status(rows[:index])
            entry = Line()
            if status:
                entry["status"] = cast(LineStatus, status)
            if rows[index + 1 :]:
                _calls(entry, rows[index + 1 :])
            insert(result["lines"], port(head[1]), entry, head[0])
        return result
