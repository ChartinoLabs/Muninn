"""Parse IOS-XE show system insecure profile output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._insecure_config import Finding, details, report_lines
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_system_insecure_profile import (
        ShowSystemInsecureProfileResultWithNulls,
    )


Module = Annotated[str, SchemaDoc("Security profile module name.")]
Submode = Annotated[str, SchemaDoc("Configuration submode.")]
CommandRegex = Annotated[
    str, SchemaDoc("Command regular expression as printed by the CLI.")
]


class Pattern(Finding):
    """One security pattern within a module and submode."""

    entry_number: int
    submode_string: NotRequired[str]
    restriction: str
    execmode: str


class ProfileSummary(TypedDict):
    """Pattern count and operational status of the profile."""

    total_security_patterns: NotRequired[int]
    profile_status: str
    hash_table_status: str
    bloom_filter_status: str
    note: str


class SubmodeDatabase(TypedDict):
    """Configuration submodes and database summary."""

    generated: str
    submode_type: str
    submodes: dict[Submode, int]
    total_configuration_submodes: NotRequired[int]
    database_status: str
    hash_table_status: str
    note: str


ModulePatterns = dict[Submode, dict[CommandRegex, Pattern]]


class ShowSystemInsecureProfileResult(TypedDict):
    """Security patterns by module, submode, and command expression."""

    generated: str
    total_patterns_loaded: NotRequired[int]
    profile_type: str
    modules_discovered: NotRequired[int]
    modules: dict[Module, ModulePatterns]
    profile_summary: NotRequired[ProfileSummary]
    submode_database: NotRequired[SubmodeDatabase]


def _module(lines: Lines, name: str) -> ModulePatterns:
    patterns: ModulePatterns = {}
    while header := lines.take(r"\| ENTRY (\d+) FOR MODULE:\s+(\S+)\s+\|"):
        if header[2] != name:
            raise ValueError(f"Wrong module: {header[0]}")
        mode = lines.expect(r"\|\s+Submode:\s+(.+)")[1]
        submode = lines.value(r"\|\s+Submode String:\s+(.+)")
        lines.expect(rf"\|\s+Module:\s+{re.escape(name)}")
        regex = lines.expect(r"\|\s+Command Regex:\s+(.+)")
        entry = Pattern(
            **details(lines),
            entry_number=int(header[1]),
            restriction=lines.expect(r"\|\s+Restriction:\s+(.+)")[1],
            execmode=lines.expect(r"\|\s+Execmode:\s+(.+)")[1],
        )
        if submode and submode != "NULL":
            entry["submode_string"] = submode
        add(patterns.setdefault(mode, {}), regex[1], entry, regex[0])
    if not patterns:
        raise ValueError(f"Missing entries for {name}: {lines.next_line}")
    return patterns


def _modules(lines: Lines) -> dict[str, ModulePatterns]:
    modules: dict[str, ModulePatterns] = {}
    while row := lines.take(r"\| MODULE:\s+(\S+)\s+\|"):
        add(modules, row[1], _module(lines, row[1]), row[0])
    return modules


def _summary(lines: Lines) -> ProfileSummary:
    count = lines.number(r"Total Security Patterns:\s+(.+)")
    result = ProfileSummary(
        profile_status=lines.expect("Profile Status: (.+)")[1],
        hash_table_status=lines.expect("Hash Table Status: (.+)")[1],
        bloom_filter_status=lines.expect("Bloom Filter Status: (.+)")[1],
        note=lines.expect("NOTE: (.+)")[1] + " " + lines.expect(r"against .+")[0],
    )
    if count is not None:
        result["total_security_patterns"] = count
    return result


def _submodes(lines: Lines) -> SubmodeDatabase:
    generated = lines.expect("Generated: (.+)")[1]
    kind = lines.expect("Submode Type: (.+)")[1]
    lines.expect("Displaying all loaded insecure CLI submodes:")
    lines.expect(r"\| No\. \|\s+Configuration Submode \|")
    modes: dict[str, int] = {}
    while row := lines.take(r"\|\s+(\d+)\s+\|\s+(.+?)\s+\|"):
        add(modes, row[2], int(row[1]), row[0])
    lines.expect("SUBMODE SUMMARY")
    count = lines.number("Total Configuration Submodes: (.+)")
    result = SubmodeDatabase(
        generated=generated,
        submode_type=kind,
        submodes=modes,
        database_status=lines.expect("Submode Database Status: (.+)")[1],
        hash_table_status=lines.expect("Submode Hash Table Status: (.+)")[1],
        note=lines.expect("NOTE: (.+)")[1] + " " + lines.expect("validated .+")[0],
    )
    if count is not None:
        result["total_configuration_submodes"] = count
    return result


@register(OS.CISCO_IOSXE, "show system insecure profile")
class ShowSystemInsecureProfileParser(
    BaseParser[
        ShowSystemInsecureProfileResult, "ShowSystemInsecureProfileResultWithNulls"
    ]
):
    """Parse show system insecure profile."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowSystemInsecureProfileResult:
        """Read show system insecure profile output."""
        lines = report_lines(output)
        lines.expect("INSECURE CLI SECURITY PROFILE")
        generated = lines.expect("Generated: (.+)")[1]
        count = lines.number("Total Patterns Loaded: (.+)")
        kind = lines.expect("Profile Type: (.+)")[1]
        lines.expect("Displaying all loaded insecure CLI patterns:")
        lines.expect("Displaying all loaded insecure CLI patterns grouped by module:")
        modules = lines.number(
            "Dynamically discovered (.+) modules in security database"
        )
        result = ShowSystemInsecureProfileResult(
            generated=generated,
            profile_type=kind,
            modules=_modules(lines),
        )
        if count is not None:
            result["total_patterns_loaded"] = count
        if modules is not None:
            result["modules_discovered"] = modules
        if lines.take("PROFILE SUMMARY"):
            result["profile_summary"] = _summary(lines)
        if lines.take("INSECURE CLI SUBMODE DATABASE"):
            result["submode_database"] = _submodes(lines)
        lines.finish()
        return result
