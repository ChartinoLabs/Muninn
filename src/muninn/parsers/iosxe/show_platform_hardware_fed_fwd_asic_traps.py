"""Parse IOS-XE FED NPU and traffic manager trap counters."""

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
from muninn.parsers.iosxe._fed_asic import MODE, SWITCH, Asic, rows
from muninn.parsers.iosxe._fed_ifm import entry
from muninn.parsers.iosxe._fields import (
    add,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_traps import (
        ShowFedAsicTrapsResultWithNulls,
    )


TrapId = Annotated[str, SchemaDoc("Trap ID.")]


class Trap(TypedDict):
    """Trap name and counter readings."""

    name: NotRequired[str]
    prev: NotRequired[int]
    current: NotRequired[int]
    delta: NotRequired[int]


class ShowFedAsicTrapsResult(TypedDict, total=False):
    """Trap counters by ASIC and trap ID."""

    tm_traps: dict[Asic, dict[TrapId, Trap]]
    npu_traps: dict[Asic, dict[TrapId, Trap]]


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"fwd-asic traps tm-traps asic (?P<asic_id>\d+)",
    doc_template=(
        "show platform hardware fed switch <switch> fwd-asic traps "
        "tm-traps asic <asic-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"fwd-asic traps tm-traps asic (?P<asic_id>\d+)",
    doc_template=(
        "show platform hardware fed <mode> fwd-asic traps tm-traps asic <asic-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"fwd-asic traps npu-traps asic (?P<asic_id>\d+)",
    doc_template=(
        "show platform hardware fed switch <switch> fwd-asic traps "
        "npu-traps asic <asic-id>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"fwd-asic traps npu-traps asic (?P<asic_id>\d+)",
    doc_template=(
        "show platform hardware fed <mode> fwd-asic traps npu-traps asic <asic-id>"
    ),
)
class ShowFedAsicTrapsParser(
    BaseParser[ShowFedAsicTrapsResult, "ShowFedAsicTrapsResultWithNulls"]
):
    """Parse FED NPU and traffic manager trap counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowFedAsicTrapsResult:
        """Read NPU and traffic manager trap counters."""
        lines = rows(output)
        if len(lines) < 2:
            raise ValueError(f"Missing trap table: {lines}")
        header = re.fullmatch(
            r"Trap ID\s*\|\s*Asic\s*\|\s*(TM Trap|NPU Trap Name)\s*\|"
            r"\s*Prev\s*\|\s*Current\s*\|\s*Delta",
            lines[0],
        )
        if not header:
            raise ValueError(f"Invalid trap heading: {lines[0]}")
        asics: dict[str, dict[str, Trap]] = {}
        for line in lines[1:]:
            cells = [s.strip() for s in line.split("|")]
            if len(cells) != 6 or not cells[0].isdecimal() or not cells[1].isdecimal():
                raise ValueError(f"Invalid trap row: {line}")
            trap = entry(Trap, "name prev current delta", cells[2:], line)
            add(asics.setdefault(cells[1], {}), cells[0], trap, line)
        if header[1] == "TM Trap":
            return {"tm_traps": asics}
        return {"npu_traps": asics}
