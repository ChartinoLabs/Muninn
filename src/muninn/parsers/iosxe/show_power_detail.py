"""Parser for 'show power' and 'show power detail' commands on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_power_detail import ShowPowerDetailResultWithNulls

SupplyLabel = Annotated[str, SchemaDoc("Power supply label, such as `PS1`.")]
FanTrayLabel = Annotated[str, SchemaDoc("Fan tray label, such as `FT1`.")]
PowerSwitch = Annotated[
    str, SchemaDoc("Switch number or `1` when no switch heading is shown.")
]


class PowerSupplyEntry(TypedDict):
    """Schema for a single power supply entry."""

    model_no: str
    type: str
    status: str
    capacity_watts: NotRequired[int]
    fan_state_0: NotRequired[str]
    fan_state_1: NotRequired[str]


class FanTrayEntry(TypedDict):
    """Schema for a single fan tray entry."""

    status: str
    fan_state_0: NotRequired[str]
    fan_state_1: NotRequired[str]


class SwitchPowerDetail(TypedDict):
    """Schema for power detail of a single switch."""

    power_supplies: NotRequired[dict[SupplyLabel, PowerSupplyEntry]]
    fan_trays: NotRequired[dict[FanTrayLabel, FanTrayEntry]]


class ShowPowerDetailResult(TypedDict):
    """Schema for 'show power' and 'show power detail' parsed output."""

    switches: dict[PowerSwitch, SwitchPowerDetail]


_COMMAND_LINE = re.compile(r"^show power(?: detail)?$", re.IGNORECASE)
_SWITCH_HEADER = re.compile(r"^Switch:\s*(?P<switch_id>\d+)\s*$")

# PS1     C9K-PWR-1500WAC-R     ac    1500 W    active     good  n.a.
_PS_ROW = re.compile(
    r"^(?P<name>PS\d+)\s+"
    r"(?P<model>\S+)\s+"
    r"(?P<type>\S+)\s+"
    r"(?P<capacity>\S+(?:\s+W)?)\s+"
    r"(?P<status>\S+)\s+"
    r"(?P<fan0>\S+)\s+"
    r"(?P<fan1>\S+)\s*$"
)

# FT1     active      good  good
_FT_ROW = re.compile(
    r"^(?P<name>FT\d+)\s+"
    r"(?P<status>\S+)\s+"
    r"(?P<fan0>\S+)\s+"
    r"(?P<fan1>\S+)\s*$"
)

_CAPACITY_PATTERN = re.compile(r"^(?P<watts>\d+)\s*W?$")


def _normalize_fan_state(value: str) -> str | None:
    """Return fan state or None if it is a sentinel value."""
    value = value.strip()
    if value in ("n.a.", "N/A", "--", ""):
        return None
    return value


def _parse_capacity(raw: str) -> int | None:
    """Parse capacity string, returning watts as int or None if unavailable."""
    raw = raw.strip()
    if raw in ("n.a.", "N/A", "--", ""):
        return None
    match = _CAPACITY_PATTERN.match(raw)
    if match:
        return int(match.group("watts"))
    return None


def _parse_ps_row(match: re.Match[str]) -> tuple[str, PowerSupplyEntry]:
    """Build a PowerSupplyEntry from a power supply regex match."""
    entry: PowerSupplyEntry = {
        "model_no": match.group("model"),
        "type": match.group("type"),
        "status": match.group("status"),
    }
    capacity = _parse_capacity(match.group("capacity"))
    if capacity is not None:
        entry["capacity_watts"] = capacity
    fan0 = _normalize_fan_state(match.group("fan0"))
    if fan0 is not None:
        entry["fan_state_0"] = fan0
    fan1 = _normalize_fan_state(match.group("fan1"))
    if fan1 is not None:
        entry["fan_state_1"] = fan1
    return match.group("name"), entry


def _parse_ft_row(match: re.Match[str]) -> tuple[str, FanTrayEntry]:
    """Build a FanTrayEntry from a fan tray regex match."""
    entry: FanTrayEntry = {
        "status": match.group("status"),
    }
    fan0 = _normalize_fan_state(match.group("fan0"))
    if fan0 is not None:
        entry["fan_state_0"] = fan0
    fan1 = _normalize_fan_state(match.group("fan1"))
    if fan1 is not None:
        entry["fan_state_1"] = fan1
    return match.group("name"), entry


def _ensure_switch(
    switches: dict[str, SwitchPowerDetail],
    switch_id: str | None,
    headerless: SwitchPowerDetail,
) -> str:
    """Ensure a switch entry exists and return its ID."""
    resolved_switch_id = switch_id or "1"
    switches.setdefault(
        resolved_switch_id,
        headerless if switch_id is None else SwitchPowerDetail(),
    )
    return resolved_switch_id


@register(OS.CISCO_IOSXE, "show power")
@register(OS.CISCO_IOSXE, "show power detail")
class ShowPowerDetailParser(
    BaseParser[ShowPowerDetailResult, "ShowPowerDetailResultWithNulls"]
):
    """Parser for 'show power' and 'show power detail' commands.

    Example output::

        Switch:1
        Power                                                    Fan States
        Supply  Model No              Type  Capacity  Status     0     1
        PS1     C9K-PWR-1500WAC-R     ac    1500 W    active     good  n.a.
        Fan                 Fan States
        Tray    Status      0     1
        FT1     active      good  good
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.ENVIRONMENT,
            ParserTag.SYSTEM,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowPowerDetailResult:
        """Parse 'show power' or 'show power detail' output.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Parsed power detail data keyed by switch number.

        Raises:
            ValueError: If no power supply or fan tray entries are found.
        """
        switches: dict[str, SwitchPowerDetail] = {}
        current_switch: str | None = None
        headerless = SwitchPowerDetail()

        for line in output.splitlines():
            line = line.strip()
            if not line or _COMMAND_LINE.match(line):
                continue

            if m := _SWITCH_HEADER.match(line):
                current_switch = _ensure_switch(
                    switches, m.group("switch_id"), headerless
                )
                continue

            if line.startswith(("Supply ", "Tray ")):
                switch = switches[current_switch] if current_switch else headerless
                if line.startswith("Supply "):
                    switch.setdefault("power_supplies", {})
                else:
                    switch.setdefault("fan_trays", {})
            elif m := _PS_ROW.match(line):
                current_switch = _ensure_switch(switches, current_switch, headerless)
                name, entry = _parse_ps_row(m)
                switches[current_switch].setdefault("power_supplies", {})[name] = entry
            elif m := _FT_ROW.match(line):
                current_switch = _ensure_switch(switches, current_switch, headerless)
                name, entry = _parse_ft_row(m)
                switches[current_switch].setdefault("fan_trays", {})[name] = entry

        if not switches:
            msg = "No power supply or fan tray entries found in output"
            raise ValueError(msg)

        return ShowPowerDetailResult(switches=switches)
