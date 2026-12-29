"""Parse HP Comware 'display device manuinfo' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_comware._comware_fields import insert, lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_comware.display_device_manuinfo import (
        DisplayDeviceManuinfoResultWithNulls,
    )


ComponentId = Annotated[str, SchemaDoc("Printed component number.")]
Serial = Annotated[str, SchemaDoc("CPU board serial number.")]


class Component(TypedDict, total=False):
    """Manufacturing fields or diagnostic messages for a component."""

    device_name: str
    serial_number: str
    mac_address: str
    manufacturing_date: str
    vendor_name: str
    product_id: str
    product_number: str
    device_id: str
    messages: list[str]


class Board(Component, total=False):
    """Board and its subordinate components."""

    fans: dict[ComponentId, Component]
    power_supplies: dict[ComponentId, Component]
    subslots: dict[ComponentId, Component]


class Slot(Board, total=False):
    """Slot with optionally identified CPU boards."""

    cpus: dict[ComponentId, dict[Serial, Board]]


class Chassis(Board, total=False):
    """Standalone manufacturing data or one numbered chassis."""

    slots: dict[ComponentId, Slot]


class DisplayDeviceManuinfoResult(Chassis, total=False):
    """Inventory in the standalone or multi-chassis layout."""

    chassis: dict[ComponentId, Chassis]


_HEADER = re.compile(
    r"(Chassis|Slot|Subslot|Fan|Power) (\d+|self)(?: CPU (\d+))?:?", re.I
)
_PARTS = {"fan": "fans", "power": "power_supplies", "subslot": "subslots"}
_LABELS = {
    "DEVICE_NAME": "device_name",
    "DEVICE_SERIAL_NUMBER": "serial_number",
    "MANU SERIAL NUMBER": "serial_number",
    "MAC_ADDRESS": "mac_address",
    "MANUFACTURING_DATE": "manufacturing_date",
    "VENDOR_NAME": "vendor_name",
    "PRODUCT ID": "product_id",
    "PRODUCT NUMBER": "product_number",
    "DEVICE_ID": "device_id",
}
_MESSAGE = re.compile(
    r"Only new chassis support this command\.|"
    r"The card does not support manufacture information\.|"
    r"The operation is not supported on the specified .+\.|"
    r"Failed to display the manufacture information of the specified .+\."
)


def _records(rows: list[str]) -> list[tuple[re.Match[str] | None, list[str]]]:
    # A standalone record starts directly with DEVICE_NAME.
    result: list[tuple[re.Match[str] | None, list[str]]] = []
    for row in rows:
        if header := _HEADER.fullmatch(row):
            result.append((header, []))
        else:
            if not result or (
                row.startswith("DEVICE_NAME:")
                and result[-1][1]
                and result[-1][1][-1].startswith("VENDOR_NAME")
            ):
                result.append((None, []))
            result[-1][1].append(row)
    return result


def _component(rows: list[str]) -> dict:
    entry: dict = {}
    for row in rows:
        if _MESSAGE.fullmatch(row):
            entry.setdefault("messages", []).append(row)
            continue
        label, sep, value = row.partition(":")
        key = _LABELS.get(label.strip())
        if not sep or not key:
            raise ValueError(f"Invalid manufacturing field: {row}")
        if populated(value.strip()):
            insert(entry, key, value.strip(), row)
    return entry


def _slot(chassis: dict, header: re.Match[str], entry: dict) -> dict:
    slots = chassis.setdefault("slots", {})
    if cpu := header[3]:
        # The same slot and CPU number can occur on different boards.
        serial = entry.get("serial_number")
        if not serial:
            raise ValueError(f"Missing CPU serial number: {header[0]}")
        boards = (
            slots.setdefault(header[2], {}).setdefault("cpus", {}).setdefault(cpu, {})
        )
        insert(boards, serial, entry, header[0])
    else:
        insert(slots, header[2], entry, header[0])
    return entry


@register(OS.HP_COMWARE, "display device manuinfo")
class DisplayDeviceManuinfoParser(
    BaseParser[DisplayDeviceManuinfoResult, "DisplayDeviceManuinfoResultWithNulls"]
):
    """Parse 'display device manuinfo'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayDeviceManuinfoResult:
        """Parse the output of 'display device manuinfo'."""
        result: dict = {}
        chassis = board = owner = result
        records = _records(lines(output))
        if not any(rows for _, rows in records):
            raise ValueError(f"Missing manufacturing fields: {output}")
        for header, rows in records:
            entry = _component(rows)
            if header is None:
                for key, value in entry.items():
                    insert(result, key, value, rows[0])
                board = owner = result
            elif header[1].lower() == "chassis":
                if header[2] != "self":
                    chassis = {}
                    insert(
                        result.setdefault("chassis", {}), header[2], chassis, header[0]
                    )
                for key, value in entry.items():
                    insert(chassis, key, value, header[0])
                board = owner = chassis
            elif header[1].lower() == "slot":
                board = _slot(chassis, header, entry)
                owner = board if header[3] else chassis
            else:
                collection = _PARTS[header[1].lower()]
                parent = board if collection == "subslots" else owner
                insert(parent.setdefault(collection, {}), header[2], entry, header[0])
        return cast(DisplayDeviceManuinfoResult, result)
