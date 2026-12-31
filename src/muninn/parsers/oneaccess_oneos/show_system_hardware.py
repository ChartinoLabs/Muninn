"""Parse OneAccess OneOS 'show system hardware' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    COUNT,
    boolean,
    cells,
    insert,
    lines,
    present,
    require,
    table,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_system_hardware import (
        ShowSystemHardwareResultWithNulls,
    )

Clock = Annotated[str, SchemaDoc("Clock name.")]
Component = Annotated[str, SchemaDoc("Component or memory area label.")]


class MemorySize(TypedDict, total=False):
    """Memory size in the units printed for this component."""

    size_gib: int
    size_mib: int
    size_mo: int
    annotation: str


class ShowSystemHardwareResult(TypedDict):
    """Hardware description, clock frequencies, and installed options."""

    device: NotRequired[str]
    cpu: NotRequired[str]
    frequencies_mhz: NotRequired[dict[Clock, int]]
    ddr_data_rate_mt_per_second: NotRequired[int]
    secure_boot_protection: NotRequired[bool]
    installed: NotRequired[list[str]]
    dsp: NotRequired[int]
    memory: NotRequired[dict[Component, MemorySize]]
    components: NotRequired[dict[Component, str]]


# Several fields can share a line. Colons inside a port description
# (for example 5/1:lifeline) belong to the value.
_LABEL = (
    r"Device|CPU|(?:Core Complex Bus|Bus|Core|DDR|Platform|FMAN|QMAN|QE) Freq|"
    r"(?:CPLD|EPLD|FPGA) (?:Index|Version)|(?:Physical |OneOS )?Ram size|"
    r"(?:Extended |Nand )?Flash size|Ram disk|Flash disk|Secure Boot protection|"
    r"Local|Uplink|Wlan(?: \d+)?|Dsp|(?:FPGA|M|PRI|FXS) Ext|FPGA|PRI|BRI|FXS"
)
_SIMPLE = {
    "Device": "device",
    "CPU": "cpu",
    "Secure Boot protection": "secure_boot_protection",
    "Dsp": "dsp",
}


def _memory(value: str, row: str) -> MemorySize:
    m = re.fullmatch(r"(\d+)(GiB|MiB|Mo)(?:\s+\((.+)\))?", value)
    if not m:
        raise ValueError(f"Invalid hardware size: {row}")
    entry: dict = {"size_" + m[2].lower(): int(m[1])}
    if m[3]:
        entry["annotation"] = m[3]
    return cast(MemorySize, entry)


def _components(result: dict, row: str) -> None:
    prefix, *items = re.split(rf"(?:^|\s+)({_LABEL})\s*:\s*", row)
    if prefix or any(" : " in value for value in items[1::2]):
        raise ValueError(f"Invalid hardware component: {row}")
    for label, value in zip(items[::2], items[1::2], strict=True):
        if not present(value):
            continue
        if label.endswith(" Freq"):
            m = require(rf"({COUNT})MHz(?: \(({COUNT}) MT/s data rate\))?", value)
            if present(m[1]):
                insert(
                    result.setdefault("frequencies_mhz", {}), label[:-5], int(m[1]), row
                )
            if present(m[2]):
                insert(result, "ddr_data_rate_mt_per_second", int(m[2]), row)
        elif label.endswith((" size", " disk")):
            insert(result.setdefault("memory", {}), label, _memory(value, row), row)
        elif label in _SIMPLE:
            key = _SIMPLE[label]
            item = cells(
                row, (key,), (value,), {"secure_boot_protection": boolean, "dsp": int}
            )
            insert(result, key, item[key], row)
        else:
            insert(result.setdefault("components", {}), label, value, row)


@register(OS.ONEACCESS_ONEOS, "show system hardware")
class ShowSystemHardwareParser(
    BaseParser[ShowSystemHardwareResult, "ShowSystemHardwareResultWithNulls"]
):
    """Parse 'show system hardware'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSystemHardwareResult:
        """Read hardware description, clock frequencies, and installed options."""
        rows = table(lines(output, cls.command), "HARDWARE DESCRIPTION")
        result: dict = {}
        for row in rows:
            if re.fullmatch(r"(?:\w+\s*:\s*(?:x\s*)?){2,}", row):
                names = re.findall(r"(\w+)\s*:\s*x", row)
                insert(result, "installed", names, row)
            else:
                _components(result, row)
        return cast(ShowSystemHardwareResult, result)
