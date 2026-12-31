"""Parse Check Point Gaia 'show asset all' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.checkpoint_gaia._gaia_fields import insert, lines, number
from muninn.registry import register
from muninn.schema import ModuleNumber, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.checkpoint_gaia.show_asset_all import ShowAssetAllResultWithNulls


DiskNumber = Annotated[str, SchemaDoc("Disk number.")]
MemorySlot = Annotated[str, SchemaDoc("Memory slot number.")]
PowerSupplyNumber = Annotated[str, SchemaDoc("Power supply number.")]


class Disk(TypedDict, total=False):
    """Disk model and capacity in the printed unit."""

    model: str
    capacity_gb: float
    capacity_tb: float


class LineCard(TypedDict, total=False):
    """Line card model and type."""

    model: str
    type: str


class PowerSupply(TypedDict, total=False):
    """Power supply name and status."""

    name: str
    status: str


class ShowAssetAllResult(TypedDict, total=False):
    """Chassis details and installed components."""

    platform: str
    model: str
    serial_number: str
    cpu_model: str
    cpu_frequency: float
    cpu_frequency_mhz: float
    number_of_cores: int
    cpu_hyperthreading: str
    number_of_disks: int
    disk: Disk
    disks: dict[DiskNumber, Disk]
    total_disks_size_tb: float
    total_disks_size_gb: float
    total_memory_mb: int
    memory_slot_size_mb: dict[MemorySlot, int]
    number_of_line_cards: int
    line_cards: dict[ModuleNumber, LineCard]
    power_supplies: dict[PowerSupplyNumber, PowerSupply]
    lom_status: str
    lom_firmware_revision: str
    ac_present: bool


_TEXT = {
    "Platform",
    "Model",
    "Serial Number",
    "CPU Model",
    "CPU Hyperthreading",
    "LOM Status",
    "LOM Firmware Revision",
}
_COUNTS = {"Number of Cores", "Number of disks", "Number of line cards"}
_SCALARS = (
    _TEXT
    | _COUNTS
    | {"CPU Frequency", "Total Memory", "Total Disks size", "AC Present"}
)
_COMPONENT = re.compile(r"(Disk|Memory Slot|Power supply|Line card) (\d+) (\w+)")
_COMPONENTS = {
    "Disk": ("disks", {"Model", "Capacity"}),
    "Memory Slot": ("memory_slot_size_mb", {"Size"}),
    "Power supply": ("power_supplies", {"name", "status"}),
    "Line card": ("line_cards", {"model", "type"}),
}


def _value(label: str, value: str) -> str:
    """Recognize a placeholder even when the unit remains in the output."""
    if label == "CPU Frequency" or label.endswith(
        (" Capacity", " Size", " size", " Memory")
    ):
        amount = re.sub(r"\s+(?:Mhz|MB|TB|GB)$", "", value, flags=re.I)
        if not populated(amount):
            return ""
    return value


def _memory(value: str, row: str) -> int:
    match = re.fullmatch(r"(\d+)\s+MB", value)
    if not match:
        raise ValueError(f"Invalid memory size: {row}")
    return int(match[1])


def _capacity(entry: dict, key: str, value: str, row: str) -> None:
    match = re.fullmatch(r"(\d+(?:\.\d+)?)\s+(TB|GB)", value)
    if not match:
        raise ValueError(f"Invalid disk capacity: {row}")
    insert(entry, f"{key}_{match[2].lower()}", float(match[1]), row)


def _component(result: dict, label: str, value: str, row: str) -> None:
    if label in {"Disk Model", "Disk Capacity"}:
        if not populated(value):
            return
        entry = result.setdefault("disk", {})
        field = label.removeprefix("Disk ")
    elif match := _COMPONENT.fullmatch(label):
        kind, index, field = match.groups()
        collection, labels = _COMPONENTS[kind]
        if field not in labels:
            raise ValueError(f"Invalid component field: {row}")
        if not populated(value):
            return
        items = result.setdefault(collection, {})
        if kind == "Memory Slot":
            insert(items, index, _memory(value, row), row)
            return
        entry = items.setdefault(index, {})
    else:
        raise ValueError(f"Invalid asset field: {row}")
    if field == "Capacity":
        _capacity(entry, "capacity", value, row)
    else:
        insert(entry, field.lower(), value, row)


def _asset(result: dict, label: str, value: str, row: str) -> None:
    key = label.lower().replace(" ", "_")
    if label in _TEXT:
        result[key] = value
    elif label in _COUNTS:
        result[key] = number(value, row)
    elif label == "CPU Frequency":
        match = re.fullmatch(r"(\d+(?:\.\d+)?)(?:\s+(Mhz))?", value, re.I)
        if not match:
            raise ValueError(f"Invalid CPU frequency: {row}")
        result["cpu_frequency_mhz" if match[2] else key] = float(match[1])
    elif label == "Total Memory":
        result["total_memory_mb"] = _memory(value, row)
    elif label == "Total Disks size":
        _capacity(result, key, value, row)
    elif label == "AC Present":
        if value.lower() not in {"yes", "no"}:
            raise ValueError(f"Invalid AC presence: {row}")
        result[key] = value.lower() == "yes"


@register(OS.CHECKPOINT_GAIA, "show asset all")
class ShowAssetAllParser(BaseParser[ShowAssetAllResult, "ShowAssetAllResultWithNulls"]):
    """Parse 'show asset all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowAssetAllResult:
        """Parse the output of 'show asset all'."""
        result: dict = {}
        seen: set[str] = set()
        for row in lines(output, cls.command):
            label, sep, value = row.strip().partition(":")
            if not sep or label in seen:
                raise ValueError(f"Invalid or duplicate asset field: {row}")
            seen.add(label)
            value = _value(label, value.strip())
            if label not in _SCALARS:
                _component(result, label, value, row)
            elif populated(value):
                _asset(result, label, value, row)
        if not result:
            raise ValueError("Missing asset details")
        return cast(ShowAssetAllResult, result)
