"""Parse IOS-XE front panel, chassis, and port LEDs."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, ModuleNumber, SchemaDoc, SwitchNumber
from muninn.tags import ParserTag

from ._routing import add, interface
from ._security import NUMBER, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_hardware_led import ShowHardwareLedResultWithNulls

LedName = Annotated[str, SchemaDoc("Indicator label printed on the panel.")]
Mode = Annotated[str, SchemaDoc("Port LED mode, such as STATUS or SPEED.")]
Role = Annotated[str, SchemaDoc("Supervisor role.")]


class PortLed(TypedDict):
    """An interface can be listed with a blank LED state."""

    state: NotRequired[str]


class PortMode(TypedDict):
    """The printed count can exceed the number of listed ports."""

    count: NotRequired[int]
    interfaces: dict[InterfaceName, PortLed]


class ManagementLed(TypedDict):
    """Management port label and LED state."""

    label: str
    state: NotRequired[str]


class Panel(TypedDict):
    """LEDs on a line card, supervisor, or switch."""

    leds: NotRequired[dict[LedName, str]]
    modes: NotRequired[dict[Mode, PortMode]]
    group_leds: NotRequired[dict[LedName, str]]


class Switch(Panel):
    """Switch panel and any separately identified components."""

    model: NotRequired[str]
    line_cards: NotRequired[dict[ModuleNumber, Panel]]
    supervisors: NotRequired[dict[Role, Panel]]
    modules: NotRequired[dict[ModuleNumber, dict[Role, Panel]]]
    management_interfaces: NotRequired[dict[InterfaceName, ManagementLed]]
    led_auto_off: NotRequired[str]
    led_hardware_state: NotRequired[str]


class ShowHardwareLedResult(TypedDict):
    """Standalone panel or numbered switches."""

    current_mode: NotRequired[str]
    switch: NotRequired[Switch]
    switches: NotRequired[dict[SwitchNumber, Switch]]


_STACK = r"show hardware led (?P<stack>(?!port\b)[^\s|]+) (?P<switch_num>\d+)"
_SWITCH = r"(?:Switch (\d+):|SWITCH:\s*(\d+))"
_MODE = rf"([A-Z ]+):\s+\({NUMBER}\)(?:\s+(.+))?"
# A beacon can report a full status message in place of a color.
_LED = r"((?!PORT STATUS:)[A-Z][A-Z0-9 -]*):\s+([^:()]+)"


def _mode(lines: Lines, row: re.Match[str]) -> PortMode:
    ports: dict[str, PortLed] = {}
    tokens: list[str] = row[3].split() if row[3] else []
    while extra := lines.take(rf"{INTERFACE_NAME}:(?:\S.*)?"):
        tokens.extend(extra[0].split())
    for token in tokens:
        match = re.fullmatch(rf"({INTERFACE_NAME}):([^:\s]*)", token)
        if not match:
            raise ValueError(f"Invalid LED port: {token} in {row[0]}")
        port: PortLed = {}
        if has_value(match[2]):
            port["state"] = match[2]
        add(ports, interface(match[1]), port, row[0])
    if not ports and row[2] != "0":
        raise ValueError(f"Missing LED ports: {row[0]}")
    mode: PortMode = {"interfaces": ports}
    if row[2]:
        mode["count"] = int(row[2])
    return mode


def _groups(row: re.Match[str]) -> dict[str, str]:
    groups: dict[str, str] = {}
    for token in row[1].split():
        match = re.fullmatch(r"([^:]+):([^:]+)", token)
        if not match:
            raise ValueError(f"Invalid LED group: {row[0]}")
        if has_value(match[2]):
            add(groups, match[1], match[2], row[0])
    return groups


def _indicator(lines: Lines, panel: Panel) -> None:
    if row := lines.take(_MODE):
        add(panel.setdefault("modes", {}), row[1], _mode(lines, row), row[0])
    elif row := lines.take(r"GROUP LED:\s+(.+)"):
        if "group_leds" in panel:
            raise ValueError(f"Duplicate LED group: {row[0]}")
        panel["group_leds"] = _groups(row)
    else:
        row = lines.expect(_LED)
        if has_value(row[2]):
            add(panel.setdefault("leds", {}), row[1], row[2], row[0])


def _card(lines: Lines, switch: Switch) -> None:
    panel: Panel = {}
    if card := lines.take(r"Line Card\s*:\s*(\d+)"):
        add(switch.setdefault("line_cards", {}), card[1], panel, card[0])
    else:
        slot = lines.take(r"MODULE: slot (\d+)")
        role = lines.expect(r"SUPERVISOR:\s+(\S+)")
        if slot:
            add(switch.setdefault("modules", {}), slot[1], {role[1]: panel}, slot[0])
        else:
            add(switch.setdefault("supervisors", {}), role[1], panel, role[0])
    while re.match(
        r"(?:PORT STATUS|BEACON|STATUS|SYSTEM|ACTIVE|GROUP LED):", lines.next_line
    ):
        _indicator(lines, panel)
    if not panel:
        raise ValueError(f"Missing card LEDs at {lines.next_line}")


def _switch(lines: Lines) -> Switch:
    switch: Switch = {}
    if model := lines.value(r"SWITCH:\s+([A-Za-z]\S*)"):
        switch["model"] = model
    while lines.rows and not re.fullmatch(_SWITCH, lines.next_line):
        if lines.next_line.startswith(("Line Card", "MODULE:", "SUPERVISOR:")):
            _card(lines, switch)
        elif mgmt := lines.take(rf"({INTERFACE_NAME}) \(([^)]+)\):\s*(\S*)"):
            entry = ManagementLed(label=mgmt[2])
            if has_value(mgmt[3]):
                entry["state"] = mgmt[3]
            add(
                switch.setdefault("management_interfaces", {}),
                interface(mgmt[1]),
                entry,
                mgmt[0],
            )
        elif lines.next_line.startswith("LED "):
            break
        else:
            _indicator(lines, switch)
    if state := lines.value(r"LED auto-off:\s+(.+)"):
        switch["led_auto_off"] = state
    if state := lines.value(r"LED Hardware State:\s+(.+)"):
        switch["led_hardware_state"] = state
    if not switch or switch.keys() == {"model"}:
        raise ValueError(f"Missing switch LEDs at {lines.next_line}")
    return switch


@register(OS.CISCO_IOSXE, _STACK, doc_template="show hardware led <stack> <switch-num>")
@register(OS.CISCO_IOSXE, "show hardware led")
class ShowHardwareLedParser(
    BaseParser[ShowHardwareLedResult, "ShowHardwareLedResultWithNulls"]
):
    """Read the front panel and per-mode port displays."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowHardwareLedResult:
        """Separate switch numbers from chassis model labels."""
        lines = Lines(output, rf"(?:show hardware led|{_STACK})")
        result: ShowHardwareLedResult = {}
        if mode := lines.value(r"Current Mode:\s+(\S+)"):
            result["current_mode"] = mode
        while row := lines.take(_SWITCH):
            add(
                result.setdefault("switches", {}),
                row[1] or row[2],
                _switch(lines),
                row[0],
            )
        if "switches" not in result:
            result["switch"] = _switch(lines)
        lines.finish()
        return result
