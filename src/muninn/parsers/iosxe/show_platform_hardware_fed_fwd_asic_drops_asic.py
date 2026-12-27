"""Parse IOS-XE FED ASIC drop counters."""

import re
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    TypedDict,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_asic import MODE, SWITCH, rows
from muninn.parsers.iosxe._fed_ifm import entry
from muninn.parsers.iosxe._fields import (
    add,
)
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_drops_asic import (
        ShowFedAsicDropsResultWithNulls,
    )


CounterName = Annotated[str, SchemaDoc("Drop counter name.")]
Slice = Annotated[str, SchemaDoc("Slice number, including -1 for global counters.")]
Ifg = Annotated[str, SchemaDoc("IFG number, including -1 for global counters.")]


class Counter(TypedDict):
    """Printed counter number and readings."""

    number: int
    prev_value: NotRequired[int]
    current_value: NotRequired[int]
    delta: NotRequired[int]
    field_value: NotRequired[int]


class ShowFedAsicDropsResult(TypedDict):
    """Drop counters by slice, IFG, and name."""

    slices: dict[Slice, dict[Ifg, dict[CounterName, Counter]]]


_LAYOUTS = {
    ("prev_value", "current_value", "delta"): "prev_value current_value delta",
    ("field_value",): "field_value",
}


def _cells(line: str) -> list[str]:
    if not line.startswith("|") or not line.endswith("|"):
        raise ValueError(f"Invalid drop table: {line}")
    return [s.strip() for s in line[1:-1].split("|")]


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"fwd-asic drops asic (?P<asic>\d+)",
    doc_template=(
        "show platform hardware fed switch <switch> fwd-asic drops asic <asic>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"fwd-asic drops asic (?P<asic_id>\d+) slice (?P<slice_id>\d+)",
    doc_template=(
        "show platform hardware fed switch <switch> fwd-asic drops asic "
        "<asic-id> slice <slice-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"fwd-asic drops asic (?P<asic_id>\d+) slice (?P<slice_id>\d+)",
    doc_template=(
        "show platform hardware fed <mode> fwd-asic drops asic <asic-id> "
        "slice <slice-id>"
    ),
)
class ShowFedAsicDropsParser(
    BaseParser[ShowFedAsicDropsResult, "ShowFedAsicDropsResultWithNulls"]
):
    """Parse FED ASIC drop counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowFedAsicDropsResult:
        """Read ASIC drop counters."""
        lines = Lines.from_rows(rows(output))
        lines.expect("Note: Slice and IFG showing -1 are global counters")
        heading = lines.expect(r"\|.*\|")[0]
        header = _cells(heading)
        keys = _LAYOUTS.get(tuple(header[4:]))
        if (
            header[:4] != ["#", "Counters Name", "slice_number", "ifg_number"]
            or not keys
            or not lines.rows
        ):
            raise ValueError(f"Invalid drop table: {heading}")
        slices: dict[str, dict[str, dict[str, Counter]]] = {}
        for line in lines.rows:
            cells = _cells(line)
            if (
                len(cells) != len(header)
                or not cells[0].isdecimal()
                or not cells[1]
                or not all(re.fullmatch(r"-?\d+", v) for v in cells[2:4])
            ):
                raise ValueError(f"Invalid drop counter: {line}")
            counters = slices.setdefault(cells[2], {}).setdefault(cells[3], {})
            add(
                counters,
                cells[1],
                entry(Counter, "number " + keys, [cells[0], *cells[4:]], line),
                line,
            )
        return {"slices": slices}
