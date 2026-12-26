"""Parse IOS-XE show controllers power inline module <module> output."""

import re
from statistics import mode
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import (
    CELL,
    add,
    blocks,
    cli_lines,
    counter_value,
    is_placeholder,
)
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_controllers_power_inline_module import (
        ShowControllersPowerInlineModuleResultWithNulls,
    )


AlchemyInstance = Annotated[str, SchemaDoc("Alchemy instance number.")]
CommandNumber = Annotated[str, SchemaDoc("Pending PoE command number.")]


class Port(TypedDict, total=False):
    """One unnamed column of Alchemy port settings and status codes."""

    pending_event_flag: str
    spare_pending_evt_flag: str
    current_state: str
    current_state_code: int
    spare_current_state: str
    spare_current_state_code: int
    current_event: str
    current_event_code: int
    spare_current_event: str
    spare_current_event_code: int
    timers: int
    spare_timers: int
    error_state: str
    error_state_code: int
    spare_error_state: str
    spare_error_state_code: int
    error_code: str
    error_code_value: int
    spare_error_code: str
    spare_error_code_value: int
    power_status: str
    spare_power_status: str
    auto_config: str
    spare_auto_config: str
    disconnect: str
    spare_disconnect: str
    detection_status: str
    detection_status_code: int
    spare_detection_status: str
    spare_detection_status_code: int
    current_class: str
    current_class_code: int
    spare_current_class: str
    spare_current_class_code: int
    pending_commands: dict[CommandNumber, int]


class Alchemy(TypedDict):
    """Controller address, unnamed ports in column order, and debug bytes."""

    address: str
    ports: list[Port]
    tweetie_debug: NotRequired[list[str]]


class ShowControllersPowerInlineModuleResult(TypedDict):
    """PoE controller data by Alchemy instance."""

    instances: dict[AlchemyInstance, Alchemy]


def _port_row(ports: list[dict], key: str, values: list[str], line: str) -> None:
    kind = Port.__annotations__.get(key)
    if kind not in (int, str) or len(ports) != len(values):
        raise ValueError(f"Invalid port row: {line}")
    for port, value in zip(ports, values, strict=True):
        if is_placeholder(value) or value == "unkn":
            continue
        if kind is int and not value.isdecimal():
            raise ValueError(f"Invalid code: {line}")
        add(port, key, kind(value), line)


def _values(line: str, size: int, width: int = 5) -> list[str]:
    """Keep a blank port cell in place only when the other columns align."""
    text = line.split(":", 1)[1].removeprefix(" ")
    tokens = list(re.finditer(CELL, text))
    if len(tokens) == size:
        return [token[0] for token in tokens]
    values = [""] * size
    for token in tokens:
        index, remainder = divmod(token.start(), width)
        if remainder or index >= size:
            raise ValueError(f"Invalid port columns: {line}")
        values[index] = token[0]
    return values


def _port_count(lines: Lines) -> int:
    # There is no port header. Use the usual row width so a sparse first
    # row cannot shift all subsequent ports or create an extra port.
    widths = []
    for line in lines.rows:
        if line.startswith(("Tweetie debug", "POE Commands")):
            break
        widths.append(len(re.findall(CELL, line.partition(":")[2])))
    return mode(widths) if widths else 0


def _ports(lines: Lines) -> list[Port]:
    ports: list[dict] = [{} for _ in range(_port_count(lines))]
    seen = set()
    while lines.rows and not lines.next_line.startswith(
        ("Tweetie debug", "POE Commands")
    ):
        row = lines.expect(r"([^:]+?)\s*:\s*(.+)")
        key = "_".join(row[1].lower().split())
        if key in seen:
            raise ValueError(f"Duplicate PoE row: {row[0]}")
        seen.add(key)
        width = (
            6
            if key.endswith(("flag", "power_status", "auto_config", "disconnect"))
            else 5
        )
        values = _values(row[0], len(ports), width)
        _port_row(ports, key, values, row[0])
        if codes := lines.take(r":\s*(.+)"):
            suffix = "_value" if key.endswith("error_code") else "_code"
            _port_row(ports, key + suffix, _values(codes[0], len(ports)), codes[0])
    if not ports:
        raise ValueError("Missing Alchemy port rows")
    return cast(list[Port], ports)


def _instance(address: str, rows: list[str]) -> Alchemy:
    lines = Lines("\n".join(rows))
    ports = _ports(lines)
    result = Alchemy(address=address, ports=ports)
    if debug := lines.take(r"Tweetie debug\s*:\s*(.+)"):
        if not re.fullmatch(r"[\da-fA-F]{1,2}(?:\s+[\da-fA-F]{1,2})*", debug[1]):
            raise ValueError(f"Invalid debug bytes: {debug[0]}")
        result["tweetie_debug"] = debug[1].split()
    if lines.take("POE Commands pending at sub:"):
        seen: set[str] = set()
        while lines.rows:
            row = lines.expect(r"Command (\d+) on each port\s*:\s*(.+)")
            if row[1] in seen:
                raise ValueError(f"Duplicate command: {row[0]}")
            seen.add(row[1])
            values = _values(row[0], len(ports))
            for port, value in zip(ports, values, strict=True):
                if (count := counter_value(value, row[0])) is not None:
                    port.setdefault("pending_commands", {})[row[1]] = count
    lines.finish()
    return result


@register(
    OS.CISCO_IOSXE,
    r"show controllers power inline module (?P<module>\d+)",
    doc_template="show controllers power inline module <module>",
)
class ShowControllersPowerInlineModuleParser(
    BaseParser[
        ShowControllersPowerInlineModuleResult,
        "ShowControllersPowerInlineModuleResultWithNulls",
    ]
):
    """Parse show controllers power inline module <module>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.POE})

    @classmethod
    def parse(cls, output: str) -> ShowControllersPowerInlineModuleResult:
        """Read show controllers power inline module <module> output."""
        instances: dict[str, Alchemy] = {}
        for header, rows in blocks(
            cli_lines(output), r"Alchemy instance (\d+), address (\S+)"
        ):
            add(instances, header[1], _instance(header[2], rows), header[0])
        if not instances:
            raise ValueError("Missing Alchemy instance")
        return ShowControllersPowerInlineModuleResult(instances=instances)
