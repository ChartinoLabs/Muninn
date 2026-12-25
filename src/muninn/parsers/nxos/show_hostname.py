"""Parse NX-OS 'show hostname' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import lines, placeholder
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_hostname import ShowHostnameResultWithNulls


class ShowHostnameResult(TypedDict):
    """NX-OS hostname."""

    hostname: str


@register(OS.CISCO_NXOS, "show hostname")
class ShowHostnameParser(BaseParser[ShowHostnameResult, "ShowHostnameResultWithNulls"]):
    """Parse 'show hostname'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowHostnameResult:
        """Read the CLI output."""
        name = "\n".join(lines(output, "show hostname"))
        if not re.fullmatch(r"[\w.-]+", name) or placeholder(name):
            raise ValueError(f"Invalid hostname: {name}")
        return {"hostname": name}
