"""Parse IOS-XE 'show network-clocks synchronization global' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._timing import Fields, interface, lines, quantity, read_field

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_network_clocks_synchronization_global import (
        ShowNetworkClocksSynchronizationGlobalResultWithNulls,
    )


class ClockSettings(TypedDict):
    """Global synchronization settings."""

    automatic_selection_process: NotRequired[str]
    equipment_clock: NotRequired[str]
    clock_mode: NotRequired[str]
    esmc: NotRequired[str]
    ssm_option: NotRequired[int]
    t0: NotRequired[str]
    hold_off_global_ms: NotRequired[int]
    wait_to_restore_global_seconds: NotRequired[int]
    tsm_delay_ms: NotRequired[int]
    revertive: NotRequired[str]


class ShowNetworkClocksSynchronizationGlobalResult(TypedDict):
    """Global network clock settings."""

    settings: ClockSettings


GLOBAL_FIELDS: Fields = {
    "Automatic selection process": ("automatic_selection_process", str),
    "Equipment Clock": ("equipment_clock", str),
    "Clock Mode": ("clock_mode", str),
    "ESMC": ("esmc", str),
    "SSM Option": ("ssm_option", int),
    "T0": ("t0", interface),
    "Hold-off (global)": ("hold_off_global_ms", quantity("ms")),
    "Wait-to-restore (global)": ("wait_to_restore_global_seconds", quantity("sec")),
    "Tsm Delay": ("tsm_delay_ms", quantity("ms")),
    "Revertive": ("revertive", str),
}


@register(OS.CISCO_IOSXE, "show network-clocks synchronization global")
class ShowNetworkClocksSynchronizationGlobalParser(
    BaseParser[
        ShowNetworkClocksSynchronizationGlobalResult,
        "ShowNetworkClocksSynchronizationGlobalResultWithNulls",
    ]
):
    """Parse show network-clocks synchronization global."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowNetworkClocksSynchronizationGlobalResult:
        """Read the reported network-clocks synchronization global data."""
        settings: dict[str, object] = {}
        for line in lines(output, cls.command):
            read_field(settings, GLOBAL_FIELDS, line)
        if not settings:
            raise ValueError("Missing global clock settings")
        return {"settings": cast(ClockSettings, settings)}
