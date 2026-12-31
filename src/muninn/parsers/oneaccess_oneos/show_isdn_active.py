"""Parse OneAccess OneOS 'show isdn active' output."""

import re
from itertools import pairwise
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    cells,
    insert,
    lines,
    port,
    present,
    require,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_isdn_active import (
        ShowIsdnActiveResultWithNulls,
    )

CallId = Annotated[str, SchemaDoc("ISDN call ID.")]


class Call(TypedDict):
    """ISDN call leg."""

    application: NotRequired[str]
    call_type: NotRequired[str]
    calling_number: NotRequired[str]
    called_number: NotRequired[str]
    duration: NotRequired[str]
    port: str
    b_channel: NotRequired[int]
    call_reference: NotRequired[str]


class ShowIsdnActiveResult(TypedDict):
    """Active ISDN calls by call ID."""

    calls: dict[CallId, Call]


def _columns(row: str) -> list[str]:
    values = row.split()
    if len(values) < 9:
        # The two right-aligned Number columns can each be blank. Preserve
        # their boundaries and the optional signaling fields after Port.
        cuts = (0, 6, 10, 27, 44, 53, 58, 64, 73, len(row))
        values = [row[a:b].strip() for a, b in pairwise(cuts)]
    if (
        len(values) != 9
        or any(" " in v for v in values)
        or not re.fullmatch(r"\d+/\d+", values[5])
        or not values[8].isdecimal()
        or (present(values[4]) and not re.fullmatch(r"\d+:\d+:\d+", values[4]))
    ):
        raise ValueError(f"Invalid ISDN call: {row}")
    return values


@register(OS.ONEACCESS_ONEOS, "show isdn active")
class ShowIsdnActiveParser(
    BaseParser[ShowIsdnActiveResult, "ShowIsdnActiveResultWithNulls"]
):
    """Parse 'show isdn active'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ShowIsdnActiveResult:
        """Read active ISDN calls by call ID."""
        rows = [
            row for row in lines(output, cls.command) if not re.fullmatch("-+", row)
        ]
        if len(rows) < 4:
            raise ValueError(f"Missing ISDN calls: {rows}")
        require("ISDN ACTIVE CALLS", rows[0])
        require(
            r"App\. Call Calling Called Call Port BChan Call-ref call-id",
            " ".join(rows[1].split()),
        )
        require("Type Number Number Duration", " ".join(rows[2].split()))
        result = ShowIsdnActiveResult(calls={})
        for row in rows[3:]:
            *values, call_id = _columns(row)
            entry = cells(
                row,
                (
                    "application",
                    "call_type",
                    "calling_number",
                    "called_number",
                    "duration",
                    "port",
                    "b_channel",
                    "call_reference",
                ),
                values,
                {"port": port, "b_channel": int},
            )
            insert(result["calls"], call_id, cast(Call, entry), row)
        return result
