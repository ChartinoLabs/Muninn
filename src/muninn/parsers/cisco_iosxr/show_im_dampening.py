"""Parse IOS-XR show im dampening output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import (
    Lines,
    check_new,
    placeholder,
    without_prompt,
)
from muninn.parsers.cisco_iosxr._system_tables import integers, table_row
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_im_dampening import (
        ShowImDampeningResultWithNulls,
    )


ProtocolName = Annotated[str, SchemaDoc("Protocol shown for the interface.")]
Capsulation = Annotated[str, SchemaDoc("Capsulation shown for the protocol.")]


class DampeningState(TypedDict):
    """Penalty and suppression for one row."""

    penalty: NotRequired[int]
    suppression: NotRequired[str]


class InterfaceDampening(TypedDict):
    """Interface totals and individual protocol rows."""

    penalty: NotRequired[int]
    suppression: NotRequired[str]
    protocols: NotRequired[dict[ProtocolName, dict[Capsulation, DampeningState]]]


class ShowImDampeningResult(TypedDict):
    """Dampening by interface."""

    interfaces: dict[InterfaceName, InterfaceDampening]


def _state(row: re.Match[str], suppression_column: int) -> DampeningState:
    penalty, suppression = row[4], row[5]
    if not suppression and row.start(4) == suppression_column:
        penalty, suppression = "", penalty
    state = cast(DampeningState, integers(row[0], penalty=penalty))
    if suppression and not placeholder(suppression):
        state["suppression"] = suppression
    return state


@register(OS.CISCO_IOSXR, "show im dampening")
class ShowImDampeningParser(
    BaseParser[ShowImDampeningResult, "ShowImDampeningResultWithNulls"]
):
    """Parse show im dampening on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowImDampeningResult:
        """Return im dampening data from the CLI output."""
        lines = Lines(without_prompt(output))
        heading = lines.require(r"Interface\s+Protocol\s+Capsulation\s+Pen\s+Sup")
        lines.require(r"[- ]+")
        interfaces: dict[str, InterfaceDampening] = {}
        seen: set[str] = set()
        while lines.line:
            line = table_row(lines, r"\S+")
            row = re.fullmatch(r"(\S+)\s+(?:(\S+)\s+(\S+)\s+)?(\S+)(?:\s+(\S+))?", line)
            if not row:
                raise ValueError(line)
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXR)
            entry = interfaces.setdefault(name, InterfaceDampening())
            state = _state(row, heading[0].index("Sup"))
            if row[2]:
                caps = entry.setdefault("protocols", {}).setdefault(row[2], {})
                check_new(caps, row[3], line)
                caps[row[3]] = state
            else:
                if name in seen:
                    raise ValueError(line)
                seen.add(name)
                entry.update(cast(InterfaceDampening, state))
        if not interfaces:
            raise ValueError("No interface dampening rows")
        return {"interfaces": interfaces}
