"""Parse IOS-XE slot and subslot PLIM counters."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import (
    add,
    blocks,
    cli_lines,
    counter_value,
    is_placeholder,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_slot_plim_statistics import (
        ShowPlatformHardwareSlotPlimStatisticsResultWithNulls,
    )

Subslot = Annotated[str, SchemaDoc("SPA slot/subslot path.")]
Interrupt = Annotated[str, SchemaDoc("Spi4 interrupt counter name.")]


class SubslotEntry(TypedDict):
    """SPA identity and reported PLIM statistics."""

    model: NotRequired[str]
    status: NotRequired[str]
    rx_packets: NotRequired[int]
    rx_bytes: NotRequired[int]
    tx_packets: NotRequired[int]
    tx_bytes: NotRequired[int]
    rx_ipc_packets: NotRequired[int]
    rx_ipc_bytes: NotRequired[int]
    tx_ipc_packets: NotRequired[int]
    tx_ipc_bytes: NotRequired[int]
    rx_ipc_err: NotRequired[int]
    tx_ipc_err: NotRequired[int]
    rx_spi4_interrupt_counters: NotRequired[dict[Interrupt, int]]
    tx_spi4_interrupt_counters: NotRequired[dict[Interrupt, int]]


class ShowPlatformHardwareSlotPlimStatisticsResult(TypedDict):
    """PLIM statistics grouped by SPA subslot."""

    subslots: dict[Subslot, SubslotEntry]


_TRAFFIC = rf"(RX|TX)( IPC)? Pkts\s+({NUMBER})\s+Bytes\s+({NUMBER})"


def _parse_subslot(entry: SubslotEntry, rows: list[str]) -> None:
    fields = cast(dict[str, object], entry)
    interrupts: dict[str, int] | None = None
    for line in rows:
        if match := re.fullmatch(_TRAFFIC, line):
            prefix = match[1].lower() + ("_ipc" if match[2] else "")
            if (packets := counter_value(match[3], line)) is not None:
                add(fields, prefix + "_packets", packets, line)
            if (size := counter_value(match[4], line)) is not None:
                add(fields, prefix + "_bytes", size, line)
        elif match := re.fullmatch(rf"(RX|TX) IPC Err ({NUMBER})", line):
            if (errors := counter_value(match[2], line)) is not None:
                add(fields, match[1].lower() + "_ipc_err", errors, line)
        elif match := re.fullmatch(r"(RX|TX) Spi4 Interrupt Counters", line):
            interrupts = {}
            add(fields, match[1].lower() + "_spi4_interrupt_counters", interrupts, line)
        elif interrupts is not None and (
            match := re.fullmatch(rf"(.+?)\s+({NUMBER})", line)
        ):
            if (count := counter_value(match[2], line)) is not None:
                add(interrupts, match[1], count, line)
        else:
            raise ValueError(f"Invalid PLIM counter: {line}")


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware slot (?P<slot>[A-Za-z0-9/]+) plim statistics",
    doc_template="show platform hardware slot <slot> plim statistics",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware slot (?P<slot>[A-Za-z0-9/]+) plim statistics internal",
    doc_template="show platform hardware slot <slot> plim statistics internal",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware subslot (?P<subslot>\d+/\d+) plim statistics",
    doc_template="show platform hardware subslot <subslot> plim statistics",
)
class ShowPlatformHardwareSlotPlimStatisticsParser(
    BaseParser[
        ShowPlatformHardwareSlotPlimStatisticsResult,
        "ShowPlatformHardwareSlotPlimStatisticsResultWithNulls",
    ]
):
    """Parse slot and subslot PLIM counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareSlotPlimStatisticsResult:
        """Read slot and subslot PLIM counters."""
        subslots: dict[str, SubslotEntry] = {}
        for match, rows in blocks(cli_lines(output), r"(\d+/\d+),\s*(\S+),\s*(.+)"):
            entry = SubslotEntry()
            if not is_placeholder(match[2]):
                entry["model"] = match[2]
            if not is_placeholder(match[3]):
                entry["status"] = match[3]
            _parse_subslot(entry, rows)
            add(subslots, match[1], entry, match[0])
        if not subslots:
            raise ValueError("Missing SPA subslots")
        return {"subslots": subslots}
