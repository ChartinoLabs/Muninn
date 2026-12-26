"""Parse IOS-XE show controller <controller> output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    blocks,
    cli_lines,
    counter_value,
    is_placeholder,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_controller import ShowControllerResultWithNulls


ControllerName = Annotated[
    str, SchemaDoc("Controller name including type and slot path.")
]
CounterLabel = Annotated[
    str, SchemaDoc("Interval counter label with its printed unit.")
]


class Interval(TypedDict):
    """Elapsed time or total interval coverage and reported counters."""

    elapsed_seconds: NotRequired[int]
    last_hours: NotRequired[int]
    intervals: NotRequired[int]
    interval_minutes: NotRequired[int]
    counters: dict[CounterLabel, int]


class Controller(TypedDict, total=False):
    """Line status, configuration, alarms, and error counters."""

    status: str
    hardware: str
    applique_type: str
    cablelength: str
    alarms: list[str]
    alarm_trigger: str
    soaking_time: int
    clearance_time: int
    ais_state: str
    los_state: str
    lof_state: str
    framing: str
    line_code: str
    clock_source: str
    ber_threshold_sf: str
    ber_threshold_sd: str
    international_bit: str
    national_bits: str
    current_mode: str
    bandwidth_limit: int
    dsu_mode: int | str
    cable_length_feet: int
    rx_febe_since_last_clear_counter: int
    rx_febe_since_reset: int
    feac_code_received: bool
    mdl_transmission: str
    current_interval: Interval
    total_data: Interval


class ShowControllerResult(TypedDict):
    """Line controllers by their printed names."""

    controllers: dict[ControllerName, Controller]


_HEADER = (
    r"((?:T1|E1)\s+\d+(?:/\d+)+|(?:Serial|Se)\d+(?:/\d+)+)(?: - \((.+)\))? is (.+?)\.?"
)
_SETTINGS = (
    (r"Applique type is (.+)", ("applique_type",)),
    (r"Cablelength is (.+)", ("cablelength",)),
    (r"alarm-trigger is (.+)", ("alarm_trigger",)),
    (r"Soaking time: (.+?), Clearance time: (.+)", ("soaking_time", "clearance_time")),
    (
        r"AIS State:\s*(.+?)\s+LOS State:\s*(.+?)\s+LOF State:\s*(.+)",
        ("ais_state", "los_state", "lof_state"),
    ),
    (
        r"Framing is (.+?)(?:, Line Code is (.+?))?, Clock Source is (.+?)\.?",
        ("framing", "line_code", "clock_source"),
    ),
    (
        r"BER thresholds:\s+SF = (\S+)\s+SD = (\S+)",
        ("ber_threshold_sf", "ber_threshold_sd"),
    ),
    (
        r"International Bit: (\S+), National Bits: (\S+)",
        ("international_bit", "national_bits"),
    ),
    (r"Current mode is (.+)", ("current_mode",)),
    (
        r"Bandwidth limit is (.+?), DSU mode (.+?), Cable length is (.+?) feet",
        ("bandwidth_limit", "dsu_mode", "cable_length_feet"),
    ),
    (
        r"rx FEBE since last clear counter (.+?), since reset (.+)",
        ("rx_febe_since_last_clear_counter", "rx_febe_since_reset"),
    ),
    (r"MDL transmission is (.+)", ("mdl_transmission",)),
)


def _setting(fields: dict, line: str) -> bool:
    for pattern, keys in _SETTINGS:
        if row := re.fullmatch(pattern, line):
            for key, value in zip(keys, row.groups(), strict=True):
                if value is None or is_placeholder(value):
                    continue
                kind = Controller.__annotations__[key]
                if kind is int and not value.isdecimal():
                    raise ValueError(f"Expected a number: {line}")
                add(
                    fields,
                    key,
                    int(value) if kind is not str and value.isdecimal() else value,
                    line,
                )
            return True
    return False


def _interval(line: str) -> Interval | None:
    for pattern, keys in (
        (
            rf"Data in current interval \(({NUMBER}) seconds elapsed\):",
            ("elapsed_seconds",),
        ),
        (rf"Total Data \(last ({NUMBER}) hours\)", ("last_hours",)),
        (
            rf"Total Data \(last ({NUMBER}) ({NUMBER}) minute intervals\):",
            ("intervals", "interval_minutes"),
        ),
    ):
        if row := re.fullmatch(pattern, line):
            result: dict = {"counters": {}}
            for key, value in zip(keys, row.groups(), strict=True):
                if value.isdecimal():
                    result[key] = int(value)
            return cast(Interval, result)
    return None


def _counters(interval: Interval, line: str, seen: set[str]) -> None:
    for cell in line.removesuffix(",").split(","):
        row = re.fullmatch(rf"({CELL})\s+([A-Za-z][\w -]*)", cell.strip())
        if not row or row[2] in seen:
            raise ValueError(f"Invalid or repeated interval data: {line}")
        seen.add(row[2])
        if (value := counter_value(row[1], line)) is not None:
            interval["counters"][row[2]] = value


def _alarm(fields: dict, line: str) -> None:
    alarms = fields.setdefault("alarms", [])
    if line in alarms:
        raise ValueError(f"Duplicate alarm: {line}")
    alarms.append(line)


def _controller(header: re.Match[str], rows: list[str]) -> Controller:
    fields: dict = {}
    if not is_placeholder(header[3]):
        fields["status"] = header[3]
    if header[2]:
        fields["hardware"] = header[2]
    interval = None
    seen: set[str] = set()
    for line in rows:
        if block := _interval(line):
            interval = block
            seen.clear()
            add(
                fields,
                "current_interval"
                if line.startswith("Data in current interval")
                else "total_data",
                block,
                line,
            )
        elif line == "No alarms detected.":
            add(fields, "alarms", [], line)
        elif line.startswith(("Transmitter is ", "Receiver has ")):
            _alarm(fields, line)
        elif line == "No FEAC code is being received":
            add(fields, "feac_code_received", False, line)
        elif not _setting(fields, line):
            if interval is None:
                raise ValueError(f"Unexpected controller row: {line}")
            _counters(interval, line, seen)
    return cast(Controller, fields)


@register(
    OS.CISCO_IOS,
    r"show controller (?P<controller>T1(?: ?\d+(?:/\d+)+)?)",
    doc_template="show controller <controller>",
)
@register(
    OS.CISCO_IOSXE,
    r"show controller (?P<controller>(?:T1|E1)(?: ?\d+(?:/\d+)+)?|"
    r"(?:Serial|Se) ?\d+(?:/\d+)+)",
    doc_template="show controller <controller>",
)
class ShowControllerParser(
    BaseParser[ShowControllerResult, "ShowControllerResultWithNulls"]
):
    """Parse show controller <controller>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowControllerResult:
        """Read show controller <controller> output."""
        controllers: dict[str, Controller] = {}
        for heading, rows in blocks(cli_lines(output), _HEADER):
            name = heading[1]
            # T1 and E1 are controller types. Expanding T1 as Te1 changes the type.
            if name.startswith("Se"):
                name = canonical_interface_name(name, os=OS.CISCO_IOSXE)
            add(controllers, name, _controller(heading, rows), heading[0])
        if not controllers:
            raise ValueError("Missing controller header")
        return ShowControllerResult(controllers=controllers)
