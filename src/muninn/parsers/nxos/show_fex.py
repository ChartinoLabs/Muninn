"""Parse 'show fex' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fabric import insert, reported, table

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_fex import ShowFexResultWithNulls


FexId = Annotated[str, SchemaDoc("Fabric extender number.")]


class FabricExtender(TypedDict, total=False):
    """Identification and operating state of one fabric extender."""

    description: str
    state: str
    model: str
    serial_number: str


class ShowFexResult(TypedDict):
    """Fabric extenders by number."""

    fexes: dict[FexId, FabricExtender]


def _columns(line: str, heading: str) -> tuple[str, str, str, str, str]:
    """Locate the inventory columns even if the model or serial is missing."""
    words = list(re.finditer(r"\S+", line))
    if len(words) < 2 or not words[0][0].isdecimal():
        raise ValueError(f"Invalid FEX row: {line}")
    number = words.pop(0)[0]
    # The headings are centered. Models start up to six spaces before Model,
    # and serial numbers up to three before Serial in the wider layout.
    serial_start = heading.index("Serial") - 3
    model_start = heading.index("Model") - 6
    # A short description or placeholder can pull both inventory columns
    # left. Check which headings the values span as well as their starts.
    has_serial = (
        words[-1].start() >= serial_start
        or (len(words) > 1 and words[-2].start() >= model_start)
        or (
            words[-1].start() > heading.index("Model")
            and words[-1].end() > heading.index("Serial")
        )
    )
    serial = words.pop()[0] if has_serial else ""
    shifted = bool(
        serial
        and words
        and words[-1].start() < model_start
        and words[-1].end() > heading.index("Model")
    )
    model = (
        words.pop()[0]
        if words and (words[-1].start() >= model_start or shifted)
        else ""
    )
    if not words or (
        not model and not serial and words[-1].end() < heading.index("State")
    ):
        raise ValueError(f"Invalid FEX row: {line}")
    first, last = words[0].start(), words[-1].end()
    # The right-aligned state starts at 34 in the online table, 33 in
    # the download table. A description can fill the preceding space.
    state = 33 if heading.index("State") > 33 else 34
    if words[-1].start() < min(state, heading.index("State")) and last > state:
        return number, line[first:state].strip(), line[state:last], model, serial
    while len(words) > 1 and words[-2].end() == words[-1].start() - 1:
        if words[-2].start() < state:
            break
        words.pop()
    start = words[-1].start()
    if start < min(state, heading.index("State")) and last <= state and not shifted:
        return number, line[first:last], "", model, serial
    return number, line[first:start].strip(), line[start:last], model, serial


@register(OS.CISCO_NXOS, "show fex")
class ShowFexParser(BaseParser[ShowFexResult, "ShowFexResultWithNulls"]):
    """Parse 'show fex' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFexResult:
        """Keep internal description spacing while stripping column padding."""
        fexes: dict[str, FabricExtender] = {}
        heading, lines = table(output, "Number Description State Model Serial")
        for line in lines:
            number, description, state, model, serial = _columns(line, heading)
            entry = FabricExtender()
            if reported(description):
                entry["description"] = description
            if reported(state):
                entry["state"] = state
            if reported(model):
                entry["model"] = model
            if reported(serial):
                entry["serial_number"] = serial
            insert(fexes, number, entry, line)
        if not fexes:
            raise ValueError("No fabric extenders")
        return ShowFexResult(fexes=fexes)
