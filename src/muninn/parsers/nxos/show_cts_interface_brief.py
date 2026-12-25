"""Parse NX-OS 'show cts interface brief' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, placeholder
from muninn.parsers.nxos._fields import (
    add_field,
    interface_name,
    table_cells,
    table_lines,
)
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_cts_interface_brief import (
        ShowCtsInterfaceBriefResultWithNulls,
    )


class CtsStatus(TypedDict, total=False):
    """TrustSec mode, state, and SGT settings."""

    cts_mode: str
    ifc_state: str
    sgt: int
    sgt_assignment: str
    propagate_sgt: str


class ShowCtsInterfaceBriefResult(TypedDict):
    """TrustSec summary by interface."""

    interfaces: dict[InterfaceName, CtsStatus]


_HEADER = "Interface CTS Mode IFC State SGT Assignment Propagate SGT"


def _row(line: str, positions: tuple[int, ...]) -> tuple[str, CtsStatus]:
    # The SGT and its assignment share a column. The assignment can contain
    # spaces, even when the propagation column is blank.
    before, comma, after = line.partition(",")
    if comma:
        port, mode, state, sgt = table_cells(before.rstrip(), positions[:-1])
        assignment = after.strip()
        propagate = ""
        if match := re.search(r"not set$|\S+$", after, re.I):
            prefix = after[: match.start()].strip()
            if match.start() >= positions[-1] - positions[-2] or (
                prefix and placeholder(prefix)
            ):
                assignment = prefix
                propagate = match[0]
    else:
        port, mode, state, sgt, propagate = table_cells(line, positions)
        assignment = ""
    fields: dict[str, object] = {}
    values = (mode, state, sgt, assignment, propagate)
    for key, value in zip(CtsStatus.__annotations__, values, strict=True):
        add_field(fields, CtsStatus, key, value, line)
    return interface_name(port, line), cast(CtsStatus, fields)


@register(OS.CISCO_NXOS, "show cts interface brief")
class ShowCtsInterfaceBriefParser(
    BaseParser[ShowCtsInterfaceBriefResult, "ShowCtsInterfaceBriefResultWithNulls"]
):
    """Parse 'show cts interface brief'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCtsInterfaceBriefResult:
        """Read the CLI output."""
        interfaces: dict[str, CtsStatus] = {}
        positions: tuple[int, ...] = ()
        for line in table_lines(output, "show cts interface brief"):
            if (
                SEPARATOR_DASH_SPACE_RE.fullmatch(line)
                or line == "CTS Information for Interfaces:"
            ):
                continue
            if " ".join(line.split()) == _HEADER:
                positions = tuple(
                    line.index(word)
                    for word in ("Interface", "CTS", "IFC", "Assignment", "Propagate")
                )
                continue
            name, row = _row(line, positions)
            insert(interfaces, name, row, line)
        if not interfaces:
            raise ValueError("Missing CTS interfaces")
        return {"interfaces": interfaces}
