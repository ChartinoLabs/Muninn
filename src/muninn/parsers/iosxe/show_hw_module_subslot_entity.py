"""Parse IOS-XE show hw-module subslot entity output."""

from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    Required,
    TypedDict,
    cast,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import NUMBER, Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_hw_module_subslot_entity import (
        ShowHwModuleSubslotEntityResultWithNulls,
    )

TransceiverNumber = Annotated[str, SchemaDoc("Transceiver number.")]
SensorNumber = Annotated[str, SchemaDoc("Sensor number within the sensor group.")]


class EntityStatus(TypedDict):
    """Numeric status code and its printed meaning."""

    code: NotRequired[int]
    status: NotRequired[str]


class SpaType(TypedDict):
    """SPA type code and product name."""

    code: str
    name: str


class Transceiver(TypedDict, total=False):
    """Entity indices, status, and nonzero sensor entries."""

    container_index: int
    module_entity_index: int
    port_index: int
    chassis_index: int
    operational_status: EntityStatus
    non_zero_xcvr_sensors: NotRequired[dict[SensorNumber, int]]


class ShowHwModuleSubslotEntityResult(TypedDict, total=False):
    """Entity state and sensor indices for one SPA."""

    subslot: Required[str]
    spa_type: SpaType
    last_spa_type: SpaType
    oper_status: EntityStatus
    card_status: EntityStatus
    last_trap_spa_type: SpaType
    last_trap_oper_status: EntityStatus
    last_spa_env_get_ok: str
    last_spa_env_read_time: int
    last_spa_env_read_time_ms_ago: int
    resync_reqd: str
    resync_count: int
    spa_physical_index: int
    spa_container_index: int
    transceivers: NotRequired[dict[TransceiverNumber, Transceiver]]
    non_zero_spa_temp_sensors: NotRequired[dict[SensorNumber, int]]
    non_zero_spa_volt_sensors: NotRequired[dict[SensorNumber, int]]
    non_zero_spa_power_sensors: NotRequired[dict[SensorNumber, int]]


def _spa_type(lines: Lines, label: str) -> SpaType:
    row = lines.expect(label + r":\s+\((\S+)\) (.+)")
    return SpaType(code=row[1], name=row[2])


def _status(lines: Lines, label: str) -> EntityStatus:
    row = lines.expect(label + rf":\s+\({NUMBER}\) (.+)")
    result = EntityStatus()
    if row[1]:
        result["code"] = int(row[1])
    if has_value(row[2]):
        result["status"] = row[2]
    return result


def _indices(lines: Lines, labels: tuple[str, ...]) -> dict[str, int]:
    result: dict[str, int] = {}
    for label in labels:
        if (value := lines.number(label + r":\s*(.*)")) is not None:
            result[label.lower().replace(" ", "_")] = value
    return result


def _sensors(lines: Lines, pattern: str) -> dict[str, int]:
    sensors: dict[str, int] = {}
    seen: set[str] = set()
    while row := lines.take(pattern + NUMBER):
        if row[1] in seen:
            raise ValueError(f"Duplicate sensor: {row[0]}")
        seen.add(row[1])
        if row[2]:
            sensors[row[1]] = int(row[2])
    return sensors


def _transceiver(lines: Lines) -> Transceiver:
    entry = cast(
        Transceiver,
        _indices(
            lines,
            ("container index", "module entity index", "port index", "chassis index"),
        ),
    )
    if lines.next_line.startswith("operational status:"):
        entry["operational_status"] = _status(lines, "operational status")
    if lines.take("non-zero xcvr sensors:"):
        entry["non_zero_xcvr_sensors"] = _sensors(lines, r"sensor (\d+):\s+")
    return entry


def _entity(lines: Lines) -> ShowHwModuleSubslotEntityResult:
    subslot = lines.expect(r"Entity state for SPA in subslot (\d+/\d+)")[1]
    result: dict[str, object] = {"subslot": subslot}
    for label, key, reader in (
        ("SPA type", "spa_type", _spa_type),
        ("last spa type", "last_spa_type", _spa_type),
        ("oper_status", "oper_status", _status),
        ("card status", "card_status", _status),
        ("last trap: spa type", "last_trap_spa_type", _spa_type),
        ("last trap: oper status", "last_trap_oper_status", _status),
    ):
        if lines.next_line.startswith(label + ":"):
            result[key] = reader(lines, label)
    if env := lines.value(r"last_spa_env_get_ok:\s+(.+)"):
        result["last_spa_env_get_ok"] = env
    if time := lines.take(
        rf"last_spa_env_read_time:\s+\({NUMBER}\) {NUMBER} msecs ago"
    ):
        if time[1]:
            result["last_spa_env_read_time"] = int(time[1])
        if time[2]:
            result["last_spa_env_read_time_ms_ago"] = int(time[2])
    if resync := lines.value(r"resync_reqd:\s+(.+)"):
        result["resync_reqd"] = resync
    result.update(
        _indices(lines, ("resync_count", "SPA physical index", "SPA container index"))
    )
    return cast(ShowHwModuleSubslotEntityResult, result)


@register(
    OS.CISCO_IOSXE,
    r"show hw-module subslot (?P<subslot>\d+/\d+) entity",
    doc_template="show hw-module subslot <subslot> entity",
)
class ShowHwModuleSubslotEntityParser(
    BaseParser[
        ShowHwModuleSubslotEntityResult, "ShowHwModuleSubslotEntityResultWithNulls"
    ]
):
    """Parse show hw-module subslot entity on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowHwModuleSubslotEntityResult:
        """Keep empty sensor sections when the CLI explicitly lists no indices."""
        lines = Lines("\n".join(cli_lines(output)))
        result = _entity(lines)
        while header := lines.take(r"transceiver (\d+)"):
            add(
                result.setdefault("transceivers", {}),
                header[1],
                _transceiver(lines),
                header[0],
            )
        pattern = r"sensor (\d+) has index "
        if lines.take("non-zero SPA temp sensors:"):
            result["non_zero_spa_temp_sensors"] = _sensors(lines, pattern)
        if lines.take("non-zero SPA volt sensors:"):
            result["non_zero_spa_volt_sensors"] = _sensors(lines, pattern)
        if lines.take("non-zero SPA power sensors:"):
            lines.expect("all power sensor indices are zero")
            result["non_zero_spa_power_sensors"] = {}
        lines.finish()
        return result
