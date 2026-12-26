"""Parse NX-OS hardware error counters by port."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._routing import present
from muninn.parsers.nxos._tables import NUMBER, blocks
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_hardware_internal_errors_all import (
        ShowHardwareInternalErrorsAllResultWithNulls,
    )


Slot = Annotated[str, SchemaDoc("Slot number.")]
Asic = Annotated[str, SchemaDoc("Hardware device name.")]
Instance = Annotated[str, SchemaDoc("ASIC instance number.")]
ErrorId = Annotated[str, SchemaDoc("Hardware error ID.")]


class HardwareError(TypedDict):
    """Error counter and port labels."""

    name: str
    value: NotRequired[int]
    ports: NotRequired[str]


class Device(TypedDict):
    """Device role, clearing time, and statistics by instance."""

    role: str
    module: int
    last_cleared: NotRequired[str]
    category: str
    instances: dict[Instance, dict[ErrorId, HardwareError]]


class ShowHardwareInternalErrorsAllResult(TypedDict):
    """Device error tables by slot."""

    slots: dict[Slot, dict[Asic, Device]]


_DEVICE = r"\|\s+Device:\s*(.+?)\s+Role:\s*(.+?)\s+Mod:\s*(\d+)\s+\|"
_ROW = re.compile(rf"(\d+)\s+(.+?)\s{{2,}}({NUMBER})(?:\s+(.+))?")


def _errors(rows: list[str]) -> dict[str, HardwareError]:
    if (
        len(rows) < 3
        or rows[0].split() != ["ID", "Name", "Value", "Ports"]
        or not SEPARATOR_DASH_SPACE_RE.fullmatch(rows[1])
    ):
        raise ValueError(f"Expected error table: {rows[:2]}")
    errors: dict[str, HardwareError] = {}
    for row in rows[2:]:
        if not (m := _ROW.fullmatch(row)):
            raise ValueError(f"Invalid hardware error: {row}")
        entry = HardwareError(name=m[2])
        if present(m[3]):
            entry["value"] = int(m[3])
        ports = (m[4] or "").removesuffix(" -").strip()
        if present(ports):
            entry["ports"] = ports
        insert(errors, m[1], entry, row)
    return errors


def _device(header: re.Match[str], rows: list[str]) -> Device:
    cleared = re.fullmatch(r"\| Last cleared @ (.+)", rows[0]) if rows else None
    if cleared:
        rows = rows[1:]
    if not rows or not (
        category := re.fullmatch(r"\| Device Statistics Category :: (.+)", rows[0])
    ):
        raise ValueError(f"Invalid device statistics: {rows[:1]}")
    device = Device(
        role=header[2], module=int(header[3]), category=category[1], instances={}
    )
    if cleared and present(cleared[1]):
        device["last_cleared"] = cleared[1]
    for instance, body in blocks(rows[1:], r"Instance:\s*(\d+)"):
        insert(device["instances"], instance[1], _errors(body), instance[0])
    return device


@register(OS.CISCO_NXOS, "show hardware internal errors all")
class ShowHardwareInternalErrorsAllParser(
    BaseParser[
        ShowHardwareInternalErrorsAllResult,
        "ShowHardwareInternalErrorsAllResultWithNulls",
    ]
):
    """Parse hardware error counters by port."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowHardwareInternalErrorsAllResult:
        """Parse the CLI output."""
        rows = lines(output, "show hardware internal errors all")
        result: ShowHardwareInternalErrorsAllResult = {"slots": {}}
        for slot, body in blocks(rows, r"slot\s+(\d+)"):
            devices: dict[str, Device] = {}
            content = (row for row in body if not re.fullmatch(r"=+|\|-+\|", row))
            for header, table in blocks(content, _DEVICE):
                insert(devices, header[1], _device(header, table), header[0])
            insert(result["slots"], slot[1], devices, slot[0])
        return result
