"""Parse IOS-XE 'show redundancy rpr' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset, output_lines
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc, SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_redundancy_rpr import ShowRedundancyRprResultWithNulls


SlotNumber = Annotated[str, SchemaDoc("Processor slot number.")]


class ProcessorEntry(TypedDict):
    """Processor state and software information for one slot."""

    software_state: str
    uptime_in_current_state: NotRequired[str]
    image_version: NotRequired[str]
    copyright: NotRequired[str]
    compiled: NotRequired[str]
    boot: NotRequired[str]


class ShowRedundancyRprResult(TypedDict):
    """Redundancy modes and processors by switch and slot."""

    my_switch_id: NotRequired[str]
    peer_switch_id: NotRequired[str]
    last_switchover_reason: NotRequired[str]
    configured_redundancy_mode: NotRequired[str]
    operating_redundancy_mode: NotRequired[str]
    switches: dict[SwitchNumber, dict[SlotNumber, ProcessorEntry]]


_SWITCH = re.compile(r"Switch (\d+) Slot (\d+) Processor Information:")
_SYSTEM = {
    "My Switch Id": "my_switch_id",
    "Peer Switch Id": "peer_switch_id",
    "Last switchover reason": "last_switchover_reason",
    "Configured Redundancy Mode": "configured_redundancy_mode",
    "Operating Redundancy Mode": "operating_redundancy_mode",
}
_PROCESSOR = {
    "Current Software State": "software_state",
    "Uptime in current state": "uptime_in_current_state",
    "Image Version": "image_version",
    "BOOT": "boot",
}


def _field(line: str, processor: bool) -> tuple[str, str]:
    if processor and line.startswith("Copyright (c) "):
        return "copyright", line
    if processor and line.startswith("Compiled "):
        return "compiled", line.removeprefix("Compiled ")
    label, sep, value = line.partition("=")
    fields = _PROCESSOR if processor else _SYSTEM
    if not sep or label.strip() not in fields:
        raise ValueError(f"Invalid redundancy property: {line}")
    return fields[label.strip()], value.strip()


@register(OS.CISCO_IOSXE, "show redundancy rpr")
class ShowRedundancyRprParser(
    BaseParser[ShowRedundancyRprResult, "ShowRedundancyRprResultWithNulls"]
):
    """Parse 'show redundancy rpr' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.REDUNDANCY, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowRedundancyRprResult:
        """Group processor information by the two identifiers in each heading."""
        switches: dict[str, dict[str, ProcessorEntry]] = {}
        system: dict[str, str] = {}
        fields = system
        seen: set[str] = set()
        for raw in output_lines(output, r"redundancy rpr"):
            line = raw.strip()
            if SEPARATOR_DASH_RE.fullmatch(line):
                continue
            if match := _SWITCH.fullmatch(line):
                slots = switches.setdefault(match[1], {})
                if match[2] in slots:
                    raise ValueError(f"Repeated processor: {line}")
                fields = {}
                seen.clear()
                slots[match[2]] = cast(ProcessorEntry, fields)
                continue
            key, value = _field(line, fields is not system)
            if key in seen:
                raise ValueError(f"Repeated property: {line}")
            seen.add(key)
            if not is_unset(value):
                fields[key] = value
        _validate(switches)
        result = cast(ShowRedundancyRprResult, system)
        result["switches"] = switches
        return result


def _validate(switches: dict[str, dict[str, ProcessorEntry]]) -> None:
    if not switches:
        raise ValueError("No processor information")
    for switch, slots in switches.items():
        for slot, entry in slots.items():
            if "software_state" not in entry:
                raise ValueError(
                    f"Missing software state for Switch {switch} Slot {slot}"
                )
