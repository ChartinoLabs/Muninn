"""Parse the IOS-XE SNMP MIB object listing."""

import re
from typing import TYPE_CHECKING, ClassVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import TimedHeader, timed_header
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_snmp_mib import ShowSnmpMibResultWithNulls


class ShowSnmpMibResult(TimedHeader):
    """MIB names in display order, including repeated object identifiers."""

    objects: list[str]


_OBJECT = re.compile(r"(?:[A-Za-z0-9-]+::)?[A-Za-z][A-Za-z0-9-]*(?:\.\d+)*")


@register(OS.CISCO_IOSXE, "show snmp mib")
class ShowSnmpMibParser(BaseParser[ShowSnmpMibResult, "ShowSnmpMibResultWithNulls"]):
    """Parse 'show snmp mib'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SNMP})

    @classmethod
    def parse(cls, output: str) -> ShowSnmpMibResult:
        """Keep module prefixes and numeric suffixes with each object name."""
        lines = Lines.from_rows(cli_lines(output))
        header = timed_header(lines)
        for line in lines.rows:
            if not _OBJECT.fullmatch(line):
                raise ValueError(f"Invalid MIB object: {line}")
        if not lines.rows:
            raise ValueError("Missing MIB objects")
        return ShowSnmpMibResult(objects=list(lines.rows), **header)
