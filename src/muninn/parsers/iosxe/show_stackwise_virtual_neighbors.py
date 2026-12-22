"""Parser for 'show stackwise-virtual neighbors' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import LocalInterface, SwitchNumber
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_stackwise_virtual_neighbors import (
        ShowStackwiseVirtualNeighborsResultWithNulls,
    )


class NeighborPortRemote(TypedDict):
    """Remote SVL neighbor port for a local interface."""

    remote_port: NotRequired[str]


class NeighborSwitchEntry(TypedDict):
    """SVL neighbor information for one switch."""

    svl: str
    ports: dict[LocalInterface, NeighborPortRemote]


class ShowStackwiseVirtualNeighborsResult(TypedDict):
    """Schema for 'show stackwise-virtual neighbors' parsed output."""

    switches: dict[SwitchNumber, NeighborSwitchEntry]


_FULL_ROW = re.compile(
    r"^(?P<switch>\d+)\s+"
    r"(?P<svl>\d+)\s+"
    r"(?P<local>\S+)(?:\s+(?P<remote>\S+))?\s*$",
)
_CONT_TWO = re.compile(r"^\s+(?P<local>\S+)\s+(?P<remote>\S+)\s*$")
_CONT_ONE = re.compile(r"^\s+(?P<local>\S+)\s*$")

_TABLE_HEADER = re.compile(
    r"^Switch\s+SVL\s+Local\s+Port",
    re.IGNORECASE,
)


def _canon(name: str) -> str:
    return canonical_interface_name(name, os=OS.CISCO_IOSXE)


def _skip_neighbors_preamble(stripped: str) -> bool:
    if stripped.startswith("---") or _TABLE_HEADER.match(stripped):
        return True
    return stripped.startswith("Stackwise Virtual Link")


def _parse_neighbors_table(lines: list[str]) -> dict[str, NeighborSwitchEntry]:
    switches: dict[str, NeighborSwitchEntry] = {}
    current_switch: str | None = None

    for raw in lines:
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped:
            continue
        if _skip_neighbors_preamble(stripped):
            continue

        if m := _FULL_ROW.match(stripped):
            sw = m.group("switch")
            current_switch = sw
            if sw not in switches:
                switches[sw] = NeighborSwitchEntry(
                    svl=m.group("svl"),
                    ports={},
                )
            local = _canon(m.group("local"))
            entry = NeighborPortRemote()
            if remote := m.group("remote"):
                entry["remote_port"] = _canon(remote)
            switches[sw]["ports"][local] = entry
            continue

        if current_switch is None:
            continue

        if m := _CONT_TWO.match(line):
            local = _canon(m.group("local"))
            switches[current_switch]["ports"][local] = NeighborPortRemote(
                remote_port=_canon(m.group("remote")),
            )
        elif m := _CONT_ONE.match(line):
            local = _canon(m.group("local"))
            switches[current_switch]["ports"][local] = NeighborPortRemote()

    return switches


@register(OS.CISCO_IOSXE, "show stackwise-virtual neighbors")
class ShowStackwiseVirtualNeighborsParser(
    BaseParser[
        ShowStackwiseVirtualNeighborsResult,
        "ShowStackwiseVirtualNeighborsResultWithNulls",
    ],
):
    """Parser for 'show stackwise-virtual neighbors' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowStackwiseVirtualNeighborsResult:
        """Parse 'show stackwise-virtual neighbors' output."""
        switches = _parse_neighbors_table(output.splitlines())
        if not switches:
            msg = "No SVL neighbor data found in output"
            raise ValueError(msg)

        return ShowStackwiseVirtualNeighborsResult(switches=switches)
