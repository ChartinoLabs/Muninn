"""Parse IOS-XE show ip dhcp import output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._dhcp import blocks, check_new, cli_lines, missing
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_dhcp_import import ShowIpDhcpImportResultWithNulls

PoolName = Annotated[str, SchemaDoc("DHCP address pool name.")]


class ShowIpDhcpImportResult(TypedDict):
    """Imported class names by address pool."""

    pools: dict[PoolName, list[str]]


_POOL = re.compile(r"Address Pool Name:\s*(\S+)")


@register(OS.CISCO_IOSXE, "show ip dhcp import")
class ShowIpDhcpImportParser(
    BaseParser[ShowIpDhcpImportResult, "ShowIpDhcpImportResultWithNulls"]
):
    """Parse show ip dhcp import."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ShowIpDhcpImportResult:
        """Collect the class names listed under each address pool."""
        pools: dict[str, list[str]] = {}
        for header, lines in blocks(cli_lines(output, cls.command), _POOL):
            if not lines:
                raise ValueError(f"Missing DHCP import data: {header[0]}")
            classes = pools.setdefault(header[1], [])
            for line in lines:
                match = re.fullmatch(r"Class Name:\s*(\S*|(?i:not set))", line)
                if not match:
                    raise ValueError(f"Invalid DHCP import row: {line}")
                if not missing(match[1]):
                    check_new(classes, match[1], line)
                    classes.append(match[1])
        if not pools:
            raise ValueError("Missing DHCP import pools")
        return ShowIpDhcpImportResult(pools=pools)
