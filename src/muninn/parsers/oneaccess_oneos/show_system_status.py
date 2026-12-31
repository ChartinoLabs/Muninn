"""Parse OneAccess OneOS 'show system status' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    cells,
    insert,
    lines,
    read_fields,
    require,
    table,
)
from muninn.registry import register
from muninn.schema import SchemaDoc, SensorName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_system_status import (
        ShowSystemStatusResultWithNulls,
    )

CoreId = Annotated[str, SchemaDoc("CPU core number.")]


class Core(TypedDict):
    """CPU load by sampling interval."""

    type: str
    last_second_percent: NotRequired[float]
    last_minute_percent: NotRequired[float]
    last_hour_percent: NotRequired[float]
    last_day_percent: NotRequired[float]
    last_72_hours_percent: NotRequired[float]


class Temperature(TypedDict):
    """Temperature sensor and alarm threshold."""

    state: NotRequired[str]
    temperature_c: NotRequired[float]
    alarm_level_c: NotRequired[float]


class ShowSystemStatusResult(TypedDict):
    """System versions, uptime, resource usage, and temperatures."""

    device: str
    serial_number: str
    software_version: NotRequired[str]
    software_created_on: NotRequired[str]
    license_token: NotRequired[str]
    boot_version: NotRequired[str]
    boot_created_on: NotRequired[str]
    boot_flags: NotRequired[str]
    recovery_version: NotRequired[str]
    recovery_created_on: NotRequired[str]
    current_system_time: NotRequired[str]
    system_started: NotRequired[str]
    start_caused_by: NotRequired[str]
    uptime: NotRequired[str]
    system_clock_ticks: NotRequired[int]
    cpu_load_percent: NotRequired[float]
    critical_cpu_load_percent: NotRequired[float]
    non_critical_cpu_load_percent: NotRequired[float]
    average_cpu_5_minutes_percent: NotRequired[float]
    average_cpu_60_minutes_percent: NotRequired[float]
    free_ram_mb: NotRequired[float]
    max_ram_mb: NotRequired[float]
    psu: NotRequired[str]
    temperatures: NotRequired[dict[SensorName, Temperature]]
    cores: NotRequired[dict[CoreId, Core]]


_FIELDS = {
    r"Software version\s*:\s*(.+)": ("software_version",),
    r"Software created on\s*:\s*(.+)": ("software_created_on",),
    r"License token\s*:\s*(.+)": ("license_token",),
    r"Boot version\s*:\s*(.+)": ("boot_version",),
    r"Boot created on\s*:\s*(.+)": ("boot_created_on",),
    r"Boot Flags\s*:\s*(.+)": ("boot_flags",),
    r"Recovery version\s*:\s*(.+)": ("recovery_version",),
    r"Recovery created on\s*:\s*(.+)": ("recovery_created_on",),
    r"Current system time\s*:\s*(.+)": ("current_system_time",),
    r"System started\s*:\s*(.+)": ("system_started",),
    r"Start caused by\s*:\s*(.+)": ("start_caused_by",),
    r"Sys Up time\s*:\s*(.+)": ("uptime",),
    r"System clock ticks\s*:\s*(.+)": ("system_clock_ticks",),
    r"PSU\s*:\s*(.+)": ("psu",),
    r"Current CPU load\s*:\s*(\S+)%": ("cpu_load_percent",),
    r"Current Critical Tasks CPU load\s*:\s*(\S+)%": ("critical_cpu_load_percent",),
    r"Current Non Critical Tasks CPU load\s*:\s*(\S+)%": (
        "non_critical_cpu_load_percent",
    ),
    r"Average CPU load \(5 / 60 Minutes\)\s*:\s*(\S+)% / (\S+)%": (
        "average_cpu_5_minutes_percent",
        "average_cpu_60_minutes_percent",
    ),
    r"Free / Max RAM\s*:\s*(\S+)\s*/\s*(\S+) MB": ("free_ram_mb", "max_ram_mb"),
}
_HEADING = "Core Type last sec last min last hour last day last 72 hours"


def _decimal(value: str) -> float:
    return float(value.replace(",", "."))


_CONVERT = {
    "system_clock_ticks": int,
    **{
        key: _decimal
        for keys in _FIELDS.values()
        for key in keys
        if key.endswith(("_percent", "_mb"))
    },
}


def _cores(rows: list[str]) -> dict[str, Core]:
    cores: dict[str, Core] = {}
    keys = (
        "last_second_percent",
        "last_minute_percent",
        "last_hour_percent",
        "last_day_percent",
        "last_72_hours_percent",
    )
    for row in rows:
        m = require(r"(\d+)\s+(\S+)" + r"\s+(\S+)\s*%" * 5, row)
        entry = cells(row, keys, m.groups()[2:], dict.fromkeys(keys, _decimal))
        entry["type"] = m[2]
        insert(cores, m[1], cast(Core, entry), row)
    return cores


def _temperatures(rows: list[str]) -> dict[str, Temperature]:
    sensors: dict[str, Temperature] = {}
    while rows and not rows[0].startswith("Core "):
        row = rows.pop(0)
        m = require(r"(.+?)\s+(\S+)\s+(\S+) C \(alarm level:\s*(\S+) C\)", row)
        keys = ("state", "temperature_c", "alarm_level_c")
        entry = cells(row, keys, m.groups()[1:], dict.fromkeys(keys[1:], _decimal))
        insert(sensors, m[1], cast(Temperature, entry), row)
    return sensors


@register(OS.ONEACCESS_ONEOS, "show system status")
class ShowSystemStatusParser(
    BaseParser[ShowSystemStatusResult, "ShowSystemStatusResultWithNulls"]
):
    """Parse 'show system status'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSystemStatusResult:
        """Read system versions, uptime, resource usage, and temperatures."""
        rows = lines(output, cls.command)
        head = require(r"System Information for device (.+) S/N (\S+)", rows.pop(0))
        result: dict = {"device": head[1], "serial_number": head[2]}
        while rows:
            row = rows.pop(0)
            if row.startswith("Core "):
                result["cores"] = _cores(table([row, *rows], _HEADING))
                break
            if row == "Temperatures:":
                insert(result, "temperatures", _temperatures(rows), row)
            else:
                read_fields(result, row, _FIELDS, _CONVERT)
        return cast(ShowSystemStatusResult, result)
