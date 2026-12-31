"""Parse Brocade NetIron 'show optic' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.brocade_netiron._netiron_fields import (
    MISSING,
    cells,
    insert,
    lines,
    match,
    port,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.brocade_netiron.show_optic import (
        ShowOpticResultWithNulls,
    )


class Optic(TypedDict, total=False):
    """Measurements and independent alarm states for one port."""

    temperature_c: float
    tx_power_dbm: float
    tx_power_uw: int
    rx_power_dbm: float
    rx_power_uw: int
    tx_bias_current_ma: float
    temperature_status: str
    tx_power_status: str
    rx_power_status: str
    tx_bias_current_status: str


class ShowOpticResult(TypedDict):
    """Optical monitoring by port, including ports with no readings."""

    interfaces: dict[InterfaceName, Optic]


_NUMBER = rf"([+-]?\d+(?:\.\d+)?|{MISSING})"
_POWER = rf"(?:{_NUMBER}\s+dBm(?:/\s*(\d+|{MISSING})\s+uW)?|{MISSING})"
_READINGS = (
    rf"(\d+/\d+)\s+(?:{_NUMBER}\s+C|{MISSING})"
    rf"\s+{_POWER}\s+{_POWER}(?:\s+(?:{_NUMBER}\s+mA|{MISSING}))?"
)
_VALUES = (
    "temperature_c",
    "tx_power_dbm",
    "tx_power_uw",
    "rx_power_dbm",
    "rx_power_uw",
    "tx_bias_current_ma",
)
_STATES = (
    "temperature_status",
    "tx_power_status",
    "rx_power_status",
    "tx_bias_current_status",
)


def _statuses(row: str, states: str) -> dict[str, str | int]:
    words = states.split()
    if not states[0].isspace() or len(words) not in (3, 4):
        raise ValueError(f"Invalid optic status after {row}: {states}")
    values = words
    if len(words) == 3:
        # Status labels are centered under the four readings. A missing label
        # must not move the remaining alarms to different measurements.
        cuts = (0, 17, 41, 63) if "uW" in row else (0, 16, 31, 46)
        values = [
            states[left:right].strip()
            for left, right in zip(cuts, (*cuts[1:], len(states)), strict=True)
        ]
        if [value for value in values if value] != words:
            raise ValueError(f"Invalid optic status after {row}: {states}")
    return cells(states, _STATES, values)


@register(OS.BROCADE_NETIRON, "show optic")
class ShowOpticParser(BaseParser[ShowOpticResult, "ShowOpticResultWithNulls"]):
    """Parse 'show optic'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOpticResult:
        """Parse the output of 'show optic'."""
        interfaces: dict[str, Optic] = {}
        rows = lines(output, cls.command, aligned=True)
        index = 0
        while index < len(rows):
            row = rows[index].strip()
            index += 1
            name, *values = match(_READINGS, row).groups()
            entry = Optic()
            for key, value in zip(_VALUES, values, strict=True):
                if populated(value):
                    cast(dict, entry)[key] = (
                        int(value) if key.endswith("_uw") else float(value)
                    )
            if index < len(rows) and not re.match(r"\s*\d+/\d+\s", rows[index]):
                states = rows[index]
                index += 1
                cast(dict, entry).update(_statuses(row, states))
            insert(interfaces, port(name), entry, row)
        return {"interfaces": interfaces}
