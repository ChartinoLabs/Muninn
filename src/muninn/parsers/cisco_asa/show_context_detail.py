"""Parse Cisco ASA ``show context detail``."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.cisco_asa._context_interfaces import context_interfaces
from muninn.parsers.iosxe._columns import is_unset
from muninn.parsers.iosxe._fields import add, blocks
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_context_detail import (
        ShowContextDetailResultWithNulls,
    )


class ContextDetail(TypedDict):
    """Status, configuration, and interface mapping of a security context."""

    status: NotRequired[str]
    config_url: NotRequired[str]
    real_interfaces: NotRequired[list[str]]
    mapped_interfaces: NotRequired[list[str]]
    resource_class: NotRequired[str]
    flags: NotRequired[str]
    id: NotRequired[str]


class ShowContextDetailResult(TypedDict):
    """Security contexts by name."""

    contexts: dict[Annotated[str, SchemaDoc("Security context name.")], ContextDetail]


def _interfaces(fields: dict, match: re.Match[str], lines: Iterator[str]) -> None:
    names = match[2]
    while names.endswith(","):
        if not (continuation := next(lines, "")):
            raise ValueError(f"Unfinished interface list: {match[0]}")
        names += continuation
    if not names or not is_unset(names):
        add(
            fields,
            match[1].lower() + "_interfaces",
            context_interfaces(names),
            match[0],
        )


def _context(status: str, rows: list[str]) -> ContextDetail:
    fields: dict = {}
    if not is_unset(status):
        fields["status"] = status
    lines = iter(rows)
    for line in lines:
        if m := re.fullmatch(r"Config URL:\s*(.*)", line):
            if m[1] != "... null ..." and not is_unset(m[1]):
                add(fields, "config_url", m[1], line)
        elif m := re.fullmatch(r"(Real|Mapped) Interfaces:\s*(.*)", line):
            _interfaces(fields, m, lines)
        elif m := re.fullmatch(r"Class: (\S+), Flags: (\S+), ID: (\S+)", line):
            for key, value in zip(
                ("resource_class", "flags", "id"), m.groups(), strict=True
            ):
                if not is_unset(value):
                    add(fields, key, value, line)
        else:
            raise ValueError(f"Invalid context detail: {line}")
    return cast(ContextDetail, fields)


@register(OS.CISCO_ASA, "show context detail")
class ShowContextDetailParser(
    BaseParser[ShowContextDetailResult, "ShowContextDetailResultWithNulls"]
):
    """Parser for Cisco ASA ``show context detail``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowContextDetailResult:
        """Parse ``show context detail`` CLI output."""
        result = ShowContextDetailResult(contexts={})
        for header, body in blocks(cli_lines(output), r'Context "([^"]+)", (.+)'):
            add(result["contexts"], header[1], _context(header[2], body), header[0])
        if not result["contexts"]:
            raise ValueError("No contexts")
        return result
