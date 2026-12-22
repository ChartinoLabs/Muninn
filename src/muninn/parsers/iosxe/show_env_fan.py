"""Parse IOS-XE show env fan output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from .show_environment_all import FanPsEntry

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_env_fan import ShowEnvFanResultWithNulls

FanNumber = Annotated[str, SchemaDoc("Fan number.")]
SupplyNumber = Annotated[str, SchemaDoc("Power supply number.")]
SwitchNumber = Annotated[str, SchemaDoc("Switch number.")]


class Fan(TypedDict):
    """Chassis fan."""

    state: str
    speed: NotRequired[int]
    airflow: NotRequired[str]


class Switch(TypedDict):
    """Fans on one switch."""

    fans: dict[FanNumber, Fan]
    fan_power_supplies: NotRequired[dict[SupplyNumber, FanPsEntry]]


class ShowEnvFanResult(TypedDict):
    """Fans by stack member."""

    switches: dict[SwitchNumber, Switch]


def _fan_row(line: str) -> tuple[str, str, Fan]:
    number, key, speed, state, airflow = (part.strip() for part in line.split("\t"))
    if not number.isdecimal() or not key.isdecimal() or not state:
        raise ValueError(f"Invalid fan: {line}")
    fan = Fan(state=state)
    if speed.lower() not in {"", "none", "n/a", "-"}:
        fan["speed"] = int(speed)
    if airflow.lower() not in {"none", "n/a", "-"}:
        fan["airflow"] = airflow
    return number, key, fan


_STATUS = re.compile(r"Switch (\d+) FAN (\d+) is (.+)")
_PS = re.compile(r"FAN PS-(\d+) is (.+)")


@register(OS.CISCO_IOSXE, r"show env fan")
class ShowEnvFanParser(BaseParser[ShowEnvFanResult, "ShowEnvFanResultWithNulls"]):
    """Parse env fan data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ENVIRONMENT})

    @classmethod
    def parse(cls, output: str) -> ShowEnvFanResult:
        """Extract the reported values."""
        switches: dict[str, Switch] = {}
        current = None
        for raw in output.splitlines():
            line = raw.strip()
            if re.match(r"Switch\s+FAN\s+Speed", line):
                current = None
                continue
            if re.match(r"\d+[ ]*\t", line):
                number, key, fan = _fan_row(line)
            elif match := _STATUS.fullmatch(line):
                number, key, state = match.groups()
                fan = Fan(state=state)
            elif match := _PS.fullmatch(line):
                slot, state = match.groups()
                if current is None or slot in current.get("fan_power_supplies", {}):
                    raise ValueError(f"Unmatched power supply fan: {line}")
                current.setdefault("fan_power_supplies", {})[slot] = FanPsEntry(
                    state=state
                )
                continue
            elif re.match(r"(?:Switch \d+ FAN|FAN PS-)", line):
                raise ValueError(f"Invalid fan: {line}")
            else:
                continue
            current = switches.setdefault(number, Switch(fans={}))
            if key in current["fans"]:
                raise ValueError(f"Duplicate fan: {line}")
            current["fans"][key] = fan
        if not switches:
            raise ValueError("No fans")
        return ShowEnvFanResult(switches=switches)
