"""Parse NX-OS 'show mac address-table limit' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

from ._cli import insert
from ._tables import NUMBER, fields, raw_lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_mac_address_table_limit import (
        ShowMacAddressTableLimitResultWithNulls,
    )


class Limit(TypedDict, total=False):
    """Configured limit and action with their current state."""

    configured_limit: int
    current_count: int
    configured_action: str
    currently: str


class ShowMacAddressTableLimitResult(TypedDict):
    """System and per-VLAN MAC address limits."""

    system: Limit
    vlans: dict[VlanId, Limit]


_SYSTEM = (
    rf"Configured System Limit: (?P<configured_limit>{NUMBER})",
    rf"Current System Count: (?P<current_count>{NUMBER})",
    r"Configured System Action: (?P<configured_action>.+)",
    r"Currently System is: (?P<currently>.+)",
)
_ROW = (
    rf"(?P<configured_limit>{NUMBER}) (?P<current_count>{NUMBER}) "
    r"(?P<configured_action>(?i:not set)|\S+) (?P<currently>.+)",
)
_COUNTS = {"configured_limit", "current_count"}


def _vlan_data(line: str, starts: list[int]) -> str:
    # Keep multiword behavior text together if the action cell is blank.
    if line[: starts[0]].strip() == line.split()[0]:
        end = len(line)
        for start in reversed(starts):
            if not line[start:end].strip():
                line = line[:start] + " - " + line[start:]
            end = start
    return " ".join(line.split()[1:])


@register(OS.CISCO_NXOS, "show mac address-table limit")
class ShowMacAddressTableLimitParser(
    BaseParser[
        ShowMacAddressTableLimitResult, "ShowMacAddressTableLimitResultWithNulls"
    ]
):
    """Parse show mac address-table limit on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacAddressTableLimitResult:
        """Read the CLI output."""
        system = Limit()
        vlans: dict[str, Limit] = {}
        rows = iter(raw_lines(output))
        for raw in rows:
            line = " ".join(raw.split())
            if line == "Vlan Conf Limit Curr Count Cfg Action Currently":
                break
            if not fields(line, _SYSTEM, system, _COUNTS):
                raise ValueError(f"Invalid system limit: {line}")
        else:
            raise ValueError("Missing VLAN limit header")
        header = raw.lstrip()
        starts = [header.index(label) for label in ("Conf", "Curr", "Cfg", "Currently")]
        for raw in rows:
            if SEPARATOR_DASH_SPACE_RE.fullmatch(raw):
                continue
            line = raw.lstrip()
            vlan = line.split()[0]
            data = _vlan_data(line, starts)
            limit = Limit()
            if not vlan.isdecimal() or not fields(data, _ROW, limit, _COUNTS):
                raise ValueError(f"Invalid VLAN limit: {line}")
            insert(vlans, vlan, limit, line)
        if not system or not vlans:
            raise ValueError("Missing system or VLAN limits")
        return {"system": system, "vlans": vlans}
