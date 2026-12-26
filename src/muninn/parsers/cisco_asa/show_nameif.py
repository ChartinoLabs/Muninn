"""Parse Cisco ASA ``show nameif``."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.parsers.iosxe._fields import sparse_row
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_nameif import ShowNameifResultWithNulls


class InterfaceEntry(TypedDict):
    """Logical name and security level."""

    nameif: NotRequired[str]
    security: NotRequired[int]


class ShowNameifResult(TypedDict):
    """Interface name assignments."""

    interfaces: dict[InterfaceName, InterfaceEntry]


@register(OS.CISCO_ASA, "show nameif")
class ShowNameifParser(BaseParser[ShowNameifResult, "ShowNameifResultWithNulls"]):
    """Parser for Cisco ASA ``show nameif``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowNameifResult:
        """Parse ``show nameif`` CLI output."""
        interfaces: dict[str, InterfaceEntry] = {}
        rows = iter(cli_lines(output))
        gaps = ()
        for line in rows:
            if line.split() == ["Interface", "Name", "Security"]:
                gaps = (line.index("Name") - 1, line.index("Security") - 1)
                continue
            if " " not in line:
                line += " " + next(rows, "")
            if gaps:
                line = sparse_row(line, gaps)
            if not (
                m := re.fullmatch(
                    rf"({INTERFACE_NAME})\s+(\S+)(?:\s+({NUMBER}))?", line
                )
            ):
                raise ValueError(f"Invalid nameif row: {line}")
            name = canonical_interface_name(m[1], os=cls.os)
            if name in interfaces:
                raise ValueError(f"Repeated interface: {line}")
            interfaces[name] = {}
            if not is_unset(m[2]):
                interfaces[name]["nameif"] = m[2]
            if m[3] and not is_unset(m[3]):
                interfaces[name]["security"] = int(m[3])
        if not interfaces:
            raise ValueError("No interface names found")
        return {"interfaces": interfaces}
