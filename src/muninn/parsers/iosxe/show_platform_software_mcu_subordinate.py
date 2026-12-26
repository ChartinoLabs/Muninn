"""Parse IOS-XE MCU subordinate status."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_mcu_subordinate import (
        ShowMcuSubordinateResultWithNulls,
    )

SubId = Annotated[str, SchemaDoc("Subordinate identifier.")]
ErrorName = Annotated[str, SchemaDoc("MCU error counter label.")]


class Subordinate(TypedDict):
    """Subordinate state and communication errors."""

    state: NotRequired[str]
    last_reset_reason: NotRequired[str]
    errors: NotRequired[dict[ErrorName, int]]


class ShowMcuSubordinateResult(TypedDict):
    """MCU subordinate information."""

    subordinates: dict[SubId, Subordinate]


@register(
    OS.CISCO_IOSXE,
    r"show platform software mcu switch (?P<switch>\d+) "
    r"(?P<processor>\S+) subordinate 0",
    doc_template=(
        "show platform software mcu switch <switch> <processor> subordinate 0"
    ),
)
class ShowMcuSubordinateParser(
    BaseParser[ShowMcuSubordinateResult, "ShowMcuSubordinateResultWithNulls"]
):
    """Parse MCU subordinate status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowMcuSubordinateResult:
        """Read MCU subordinate status."""
        lines = Lines.from_rows(cli_lines(output))
        result = ShowMcuSubordinateResult(subordinates={})
        while lines.rows:
            header = lines.expect(r"showing sub info:\s*(\d+)")
            entry = Subordinate()
            if state := lines.value(r"State\s+(.+)"):
                entry["state"] = state
            if reason := lines.value(r"Last Reset Reason\s+(.+)"):
                entry["last_reset_reason"] = reason
            while row := lines.take(rf"((?:UART|Rx|Tx|PLE|SLE) .+?)\s+{NUMBER}"):
                if row[2]:
                    add(entry.setdefault("errors", {}), row[1], int(row[2]), row[0])
            if not entry:
                raise ValueError(f"Missing subordinate status: {lines.next_line}")
            add(result["subordinates"], header[1], entry, header[0])
        if not result["subordinates"]:
            raise ValueError("Missing subordinate information")
        return result
