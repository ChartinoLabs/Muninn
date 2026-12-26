"""Parser for 'show chassis fpc detail' on Juniper Junos."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._chassis import SlotNumber, blocks, check_new, lines, present

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_chassis_fpc_detail import (
        ShowChassisFpcDetailResultWithNulls,
    )


class FpcDetail(TypedDict):
    """FPC operating state, memory, and boot information."""

    state: NotRequired[str]
    temperature_status: NotRequired[str]
    dram_mb: NotRequired[int]
    rldram_mb: NotRequired[int]
    ddr_dram_mb: NotRequired[int]
    fips_capable: NotRequired[bool]
    fips_mode: NotRequired[bool]
    start_time: NotRequired[str]
    uptime: NotRequired[str]


class ShowChassisFpcDetailResult(TypedDict):
    """Detailed FPC status by slot."""

    slots: dict[SlotNumber, FpcDetail]


_FIELDS = {
    "State": "state",
    "Temperature": "temperature_status",
    "Total CPU DRAM": "dram_mb",
    "Total RLDRAM": "rldram_mb",
    "Total DDR DRAM": "ddr_dram_mb",
    "FIPS Capable": "fips_capable",
    "FIPS Mode": "fips_mode",
    "Start time": "start_time",
    "Uptime": "uptime",
}


def _entry(slot: str, rows: list[str]) -> FpcDetail:
    data: dict[str, object] = {}
    for row in rows:
        parts = re.split(r"\s{2,}", row, maxsplit=1)
        if len(parts) != 2 or parts[0] not in _FIELDS:
            raise ValueError(f"Invalid FPC detail: {row}")
        key, value = _FIELDS[parts[0]], parts[1]
        check_new(data, key, row)
        if not present(value.removesuffix(" MB")):
            continue
        if key.endswith("_mb"):
            if not (match := re.fullmatch(r"(\d+) MB", value)):
                raise ValueError(f"Invalid memory: {row}")
            data[key] = int(match[1])
        elif key.startswith("fips_"):
            if value.lower() not in {"true", "false"}:
                raise ValueError(f"Invalid FIPS flag: {row}")
            data[key] = value.lower() == "true"
        else:
            data[key] = value
    if not rows:
        raise ValueError(f"Missing details for slot {slot}")
    return cast(FpcDetail, data)


@register(OS.JUNIPER_JUNOS, "show chassis fpc detail")
class ShowChassisFpcDetailParser(
    BaseParser[ShowChassisFpcDetailResult, "ShowChassisFpcDetailResultWithNulls"]
):
    """Parse 'show chassis fpc detail' on Juniper Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowChassisFpcDetailResult:
        """Parse the CLI output."""
        grouped = blocks(lines(output, cls.command), r"Slot (\d+) information:")
        return {"slots": {key: _entry(key, rows) for key, rows in grouped.items()}}
