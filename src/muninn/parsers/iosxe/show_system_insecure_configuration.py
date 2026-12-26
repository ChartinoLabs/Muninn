"""Parse IOS-XE show system insecure configuration output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._insecure_config import Finding, details, report_lines
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_system_insecure_configuration import (
        ShowSystemInsecureConfigurationResultWithNulls,
    )


Command = Annotated[str, SchemaDoc("Active CLI command.")]
ParentCommand = Annotated[str, SchemaDoc("Parent configuration command.")]
Recommendation = Annotated[str, SchemaDoc("Security recommendation heading.")]


class Configuration(Finding):
    """An active insecure configuration entry."""

    entry_number: int
    module: str
    config_mode: str
    status: str
    severity: str


class Guidance(TypedDict):
    """Printed recommendation number and ordered action items."""

    number: int
    actions: list[str]


class Summary(TypedDict):
    """Database traversal results."""

    total_active_entries_processed: NotRequired[int]
    queue_status: str
    memory_status: str
    database_integrity: str


class ShowSystemInsecureConfigurationResult(TypedDict):
    """Global commands and commands scoped to a parent configuration."""

    generated: str
    total_active_insecure_commands: NotRequired[int]
    database_type: str
    scan_status: str
    next_update: str
    database_state: str
    commands: NotRequired[dict[Command, Configuration]]
    parent_commands: NotRequired[dict[ParentCommand, dict[Command, Configuration]]]
    database_summary: NotRequired[Summary]
    recommendations: NotRequired[dict[Recommendation, Guidance]]
    display_status: NotRequired[list[str]]


_WALK = "SECURE_CONFIG_ACTIVE_INSECURE_CONFIG_DB_WALK: "


def _entries(lines: Lines, result: ShowSystemInsecureConfigurationResult) -> None:
    walk = lines.expect(rf"{_WALK}Processing {NUMBER} active insecure CLI entries")
    total = result.get("total_active_insecure_commands")
    if walk[1]:
        if total is not None and total != int(walk[1]):
            raise ValueError(f"Inconsistent entry count: {walk[0]}")
        total = int(walk[1])
        result["total_active_insecure_commands"] = total
    while row := lines.take(
        rf"\| ACTIVE INSECURE CONFIGURATION ENTRY \[(\d+)/{NUMBER}\]"
    ):
        if row[2] and total is not None and int(row[2]) != total:
            raise ValueError(f"Inconsistent entry count: {row[0]}")
        module = lines.expect(r"\|\s+Module:\s+(.+)")[1]
        parent = lines.value(r"\|\s+Parent Command:\s+(.+)")
        command = lines.expect(r"\|\s+CLI Command:\s+(.+)")
        entry = Configuration(
            **details(lines),
            entry_number=int(row[1]),
            module=module,
            config_mode=lines.expect(r"\|\s+Config Mode:\s+(.+)")[1],
            status=lines.expect(r"\|\s+Status:\s+(.+)")[1],
            severity=lines.expect(r"\|\s+Severity:\s+(.+)")[1],
        )
        if parent and parent != "NA":
            commands = result.setdefault("parent_commands", {}).setdefault(parent, {})
        else:
            commands = result.setdefault("commands", {})
        add(commands, command[1], entry, command[0])
        lines.expect(rf"{_WALK}Processed entry {row[1]}: {re.escape(command[1])}")


def _summary(lines: Lines) -> Summary:
    count = lines.number(r"Total Active Entries Processed: (.+)")
    result = Summary(
        queue_status=lines.expect("Queue Status: (.+)")[1],
        memory_status=lines.expect("Memory Status: (.+)")[1],
        database_integrity=lines.expect("Database Integrity: (.+)")[1],
    )
    if count is not None:
        result["total_active_entries_processed"] = count
    return result


def _recommendations(lines: Lines) -> dict[str, Guidance]:
    sections: dict[str, Guidance] = {}
    while row := lines.take(r"(\d+)\. (.+):"):
        items = []
        while item := lines.take("- (.+)"):
            items.append(item[1])
        add(sections, row[2], Guidance(number=int(row[1]), actions=items), row[0])
    return sections


@register(OS.CISCO_IOSXE, "show system insecure configuration")
class ShowSystemInsecureConfigurationParser(
    BaseParser[
        ShowSystemInsecureConfigurationResult,
        "ShowSystemInsecureConfigurationResultWithNulls",
    ]
):
    """Parse show system insecure configuration."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowSystemInsecureConfigurationResult:
        """Read show system insecure configuration output."""
        lines = report_lines(output)
        lines.expect("ACTIVE INSECURE CONFIGURATION DATABASE")
        generated = lines.expect("Generated: (.+)")[1]
        total = lines.number(r"Total Active Insecure Commands: (.+)")
        result = ShowSystemInsecureConfigurationResult(
            generated=generated,
            database_type=lines.expect("Database Type: (.+)")[1],
            scan_status=lines.expect("Scan Status: (.+)")[1],
            next_update=lines.expect("Next Update: (.+)")[1],
            database_state=lines.expect("Database State: (.+)")[1],
        )
        if total is not None:
            result["total_active_insecure_commands"] = total
        _entries(lines, result)
        if lines.take("DATABASE SUMMARY"):
            result["database_summary"] = _summary(lines)
        if lines.take("SECURITY RECOMMENDATIONS"):
            result["recommendations"] = _recommendations(lines)
        while status := lines.take("display_insecure_config_summary: (.+)"):
            result.setdefault("display_status", []).append(status[1])
        lines.finish()
        return result
