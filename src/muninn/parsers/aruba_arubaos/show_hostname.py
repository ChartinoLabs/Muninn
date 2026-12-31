"""Parse ArubaOS 'show hostname' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.aruba_arubaos._arubaos_fields import lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_arubaos.show_hostname import ShowHostnameResultWithNulls


class ShowHostnameResult(TypedDict):
    """Wireless controller hostname."""

    hostname: str


@register(OS.ARUBA_ARUBAOS, "show hostname")
class ShowHostnameParser(BaseParser[ShowHostnameResult, "ShowHostnameResultWithNulls"]):
    """Parse 'show hostname'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowHostnameResult:
        """Read the hostname from the single reply line."""
        match = re.fullmatch(
            r"Hostname is[ \t]+(\S+)", "\n".join(lines(output, cls.command)).strip()
        )
        if not match or not populated(match[1]):
            raise ValueError(f"Invalid hostname reply: {output.strip()}")
        return {"hostname": match[1]}
