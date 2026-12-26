"""Parse Cisco ASA ``show name``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_name import ShowNameResultWithNulls


class ShowNameResult(TypedDict):
    """Address assignments keyed by name."""

    names: dict[Annotated[str, SchemaDoc("Configured name.")], str]


@register(OS.CISCO_ASA, "show name")
class ShowNameParser(BaseParser[ShowNameResult, "ShowNameResultWithNulls"]):
    """Parser for Cisco ASA ``show name``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowNameResult:
        """Parse ``show name`` CLI output."""
        names: dict[str, str] = {}
        for line in cli_lines(output):
            m = re.fullmatch(rf"name\s+({IPV4_ADDRESS})\s+(\S+)", line)
            if not m or m[2] in names:
                raise ValueError(f"Invalid or repeated name: {line}")
            names[m[2]] = m[1]
        if not names:
            raise ValueError("No names found")
        return {"names": names}
