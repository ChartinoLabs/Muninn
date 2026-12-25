"""Parse IOS-XR show ptp foreign-masters <interface>."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import Lines, check_new, placeholder, without_prompt

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ptp_foreign_masters import (
        ShowPtpForeignMastersResultWithNulls,
    )


MasterAddress = Annotated[str, SchemaDoc("Foreign master's transport address.")]


class Grant(TypedDict, total=False):
    """Granted rate and duration."""

    messages_per_second: int
    duration_seconds: int


class ClockProperties(TypedDict, total=False):
    """Properties received from the foreign clock."""

    domain: int
    priority1: int
    priority2: int
    clock_class: int
    accuracy: str
    offset_scaled_log_variance: str
    steps_removed: int
    time_source: str
    timescale: str
    frequency_traceable: bool
    time_traceable: bool
    current_utc_offset_seconds: int
    current_utc_offset_status: str


class Parent(TypedDict, total=False):
    """Parent clock identity."""

    clock_id: str
    port_number: int


class Master(TypedDict):
    """Transport, grants, and properties of one foreign master."""

    transport: NotRequired[str]
    mode: NotRequired[str]
    configured_priority: NotRequired[int]
    priority: NotRequired[Annotated[int, SchemaDoc("Priority shown in parentheses.")]]
    configured_clock_class: NotRequired[int]
    configured_delay_asymmetry: NotRequired[str]
    announce_granted: NotRequired[Grant]
    sync_granted: NotRequired[Grant]
    delay_resp_granted: NotRequired[Grant]
    qualified_for: NotRequired[str]
    clock_id: NotRequired[str]
    received_clock_properties: NotRequired[ClockProperties]
    parent_properties: NotRequired[Parent]


class Interface(TypedDict):
    """PTP port and foreign masters."""

    ptp_port_number: NotRequired[int]
    masters: dict[MasterAddress, Master]


class ShowPtpForeignMastersResult(TypedDict):
    """PTP clocks by interface and transport address."""

    interfaces: dict[InterfaceName, Interface]


def _properties(
    entry: object, line: str, names: tuple[str, ...], values: tuple[str, ...]
) -> None:
    """A missing property does not invalidate its neighbors on the same line."""
    fields = cast(dict[str, object], entry)
    for key, value in zip(names, values, strict=True):
        check_new(fields, key, line)
        if not value or placeholder(value):
            continue
        if key in {
            "accuracy",
            "offset_scaled_log_variance",
            "time_source",
            "timescale",
            "current_utc_offset_status",
            "clock_id",
        }:
            fields[key] = value
        else:
            try:
                fields[key] = int(value)
            except ValueError as exc:
                raise ValueError(f"Invalid clock value: {line}") from exc


def _clock(clock: ClockProperties, line: str) -> None:
    if m := re.fullmatch(
        r"Domain: (\S+), Priority1: (\S+), Priority2: (\S+), Class: (\S+)", line
    ):
        _properties(
            clock, line, ("domain", "priority1", "priority2", "clock_class"), m.groups()
        )
    elif m := re.fullmatch(r"Accuracy: (\S+), Offset scaled log variance: (\S+)", line):
        _properties(clock, line, ("accuracy", "offset_scaled_log_variance"), m.groups())
    elif m := re.fullmatch(
        r"Steps-removed: (\S+), Time source: (.+), Timescale: (.+)", line
    ):
        _properties(
            clock, line, ("steps_removed", "time_source", "timescale"), m.groups()
        )
    elif line == "Frequency-traceable, Time-traceable":
        check_new(clock, "frequency_traceable", line)
        clock.update(frequency_traceable=True, time_traceable=True)
    elif m := re.fullmatch(r"Current UTC offset: (\S+) seconds \((.+)\)", line):
        _properties(
            clock,
            line,
            ("current_utc_offset_seconds", "current_utc_offset_status"),
            m.groups(),
        )
    else:
        raise ValueError(f"Invalid received clock property: {line}")


def _parent(parent: Parent, line: str) -> None:
    if m := re.fullmatch(r"Clock ID: (\S+)", line):
        _properties(parent, line, ("clock_id",), m.groups())
    elif m := re.fullmatch(r"Port number: (\S+)", line):
        _properties(parent, line, ("port_number",), m.groups())
    else:
        raise ValueError(f"Invalid parent property: {line}")


def _detail(master: Master, line: str) -> None:
    field = line.partition(":")[0].lower().replace(" ", "_").replace("-", "_")
    check_new(master, field, line)
    if m := re.fullmatch(r"Configured priority: (\S+)(?: \((\S+)\))?", line):
        _properties(master, line, ("configured_priority", "priority"), m.groups())
    elif m := re.fullmatch(r"Configured clock class: (\S+)", line):
        _properties(master, line, ("configured_clock_class",), m.groups())
    elif m := re.fullmatch(r"Configured delay asymmetry: (.+)", line):
        if not placeholder(m[1]):
            master["configured_delay_asymmetry"] = m[1]
    elif m := re.fullmatch(
        r"(?:Announce|Sync|Delay-resp) granted:\s+(\S+) per-second,\s+(\S+) seconds",
        line,
    ):
        grant: Grant = {}
        _properties(
            grant, line, ("messages_per_second", "duration_seconds"), m.groups()
        )
        if grant:
            cast(dict[str, object], master)[field] = grant
    elif m := re.fullmatch(r"Qualified for (.+)", line):
        check_new(master, "qualified_for", line)
        if not placeholder(m[1]):
            master["qualified_for"] = m[1]
    elif m := re.fullmatch(r"Clock ID: (\S+)", line):
        _properties(master, line, ("clock_id",), m.groups())
    else:
        raise ValueError(f"Invalid master detail: {line}")


def _master(lines: Lines, masters: dict[str, Master]) -> None:
    heading = lines.require(r"([^,]+), Address (\S+), (.+)")
    check_new(masters, heading[2], heading[0])
    master: Master = {}
    if not placeholder(heading[1]):
        master["transport"] = heading[1]
    if not placeholder(heading[3]):
        master["mode"] = heading[3]
    masters[heading[2]] = master
    section = ""
    while (
        lines.line
        and not lines.line.startswith("Interface ")
        and ", Address " not in lines.line
    ):
        line = lines.require(".+")[0]
        if line in {"Received clock properties:", "Parent properties:"}:
            section = line
        elif section == "Received clock properties:":
            clock = master.get("received_clock_properties", ClockProperties())
            _clock(clock, line)
            if clock:
                master["received_clock_properties"] = clock
        elif section == "Parent properties:":
            parent = master.get("parent_properties", Parent())
            _parent(parent, line)
            if parent:
                master["parent_properties"] = parent
        else:
            try:
                _detail(master, line)
            except ValueError as exc:
                raise ValueError(f"Invalid master detail: {line}") from exc


@register(
    OS.CISCO_IOSXR,
    rf"show ptp foreign-masters (?P<interface>(?!.*\|){INTERFACE_ARGUMENT})",
    doc_template="show ptp foreign-masters <interface>",
)
class ShowPtpForeignMastersParser(
    BaseParser[ShowPtpForeignMastersResult, "ShowPtpForeignMastersResultWithNulls"]
):
    """Parse show ptp foreign-masters <interface>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowPtpForeignMastersResult:
        """Read show ptp foreign-masters output."""
        lines = Lines(without_prompt(output))
        interfaces: dict[str, Interface] = {}
        while lines.line:
            header = lines.require(r"Interface (\S+) \(PTP port number (\S+)\)")
            name = canonical_interface_name(header[1], os=OS.CISCO_IOSXR)
            check_new(interfaces, name, header[0])
            interface = Interface(masters={})
            _properties(interface, header[0], ("ptp_port_number",), (header[2],))
            interfaces[name] = interface
            _master(lines, interface["masters"])
            while lines.line and not lines.line.startswith("Interface "):
                _master(lines, interface["masters"])
        if not interfaces:
            raise ValueError("No PTP interfaces")
        return {"interfaces": interfaces}
