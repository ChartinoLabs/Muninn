"""Parse Cisco ASA ``show context``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import unwrap_names
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.cisco_asa._context_interfaces import context_interfaces
from muninn.parsers.iosxe._columns import MISSING, NUMBER, is_unset
from muninn.parsers.iosxe._fields import add, blocks, sparse_row
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_context import ShowContextResultWithNulls


class Context(TypedDict):
    """Security context with its visible interfaces and markers."""

    admin: NotRequired[bool]
    resource_class: NotRequired[str]
    interfaces: NotRequired[list[str]]
    interfaces_truncated: NotRequired[bool]
    mode: NotRequired[str]
    url: NotRequired[str]


class ShowContextResult(TypedDict):
    """Configured contexts and active count."""

    contexts: dict[Annotated[str, SchemaDoc("Security context name.")], Context]
    total_active_security_contexts: NotRequired[int]


_ROW = re.compile(rf"(\*?)(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+:\S*|{MISSING})")


def _context(m: re.Match[str], rows: list[str]) -> Context:
    entry = Context()
    if m[1]:
        entry["admin"] = True
    for key, value in (("resource_class", m[3]), ("mode", m[5]), ("url", m[6])):
        if not is_unset(value):
            cast(dict, entry)[key] = value
    names = m[4]
    for line in rows:
        if not names.endswith(",") or " " in line:
            raise ValueError(f"Invalid context continuation: {line}")
        names += line
    if names.endswith("..."):
        names = names[:-3]
        entry["interfaces_truncated"] = True
    if not is_unset(names):
        entry["interfaces"] = context_interfaces(names)
    return entry


def _aligned(line: str, gaps: tuple[int, ...]) -> str:
    cells = line.split()
    if len(cells) < 3:
        return line
    if not line.startswith("*"):
        gaps = tuple(i - 1 for i in gaps)
    if len(cells) == 4 and len(cells[0]) > gaps[0] + 1 and ":" in cells[-1]:
        line = line[: gaps[0] + 1] + " " + line[gaps[0] + 1 :]
    return sparse_row(line, gaps)


@register(OS.CISCO_ASA, "show context")
class ShowContextParser(BaseParser[ShowContextResult, "ShowContextResultWithNulls"]):
    """Parser for Cisco ASA ``show context``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowContextResult:
        """Parse ``show context`` CLI output."""
        rows = cli_lines(output, aligned=True)
        if (
            not rows
            or rows[0].split() != "Context Name Class Interfaces Mode URL".split()
        ):
            raise ValueError(f"Missing context heading: {rows[:1]}")
        result = ShowContextResult(contexts={})
        if m := re.fullmatch(
            rf"Total active Security Contexts:\s+({NUMBER})", rows[-1].strip()
        ):
            if m[1].isdecimal():
                result["total_active_security_contexts"] = int(m[1])
            rows.pop()
        elif any(
            line.strip().startswith("Total active Security Contexts:") for line in rows
        ):
            raise ValueError(f"Invalid context summary: {rows[-2:]}")
        # The leading admin marker occupies one column even when stripped.
        headings = rows[0].strip()
        gaps = tuple(
            headings.index(key) - 1 for key in ("Class", "Interfaces", "Mode", "URL")
        )
        lines = [_aligned(line.strip(), gaps) for line in unwrap_names(rows[1:])]
        for header, body in blocks(lines, _ROW.pattern):
            add(result["contexts"], header[2], _context(header, body), header[0])
        if not result["contexts"]:
            raise ValueError("Missing context rows")
        return result
