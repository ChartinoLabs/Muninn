"""Parse Alcatel-Lucent AOS 'show interfaces alias' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.alcatel_aos._aos_fields import insert, lines, table
from muninn.parsers.alcatel_aos._port_alias import (
    HEADING,
    PortAlias,
    alias_row,
    alias_rows,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.alcatel_aos.show_interfaces_alias import (
        ShowInterfacesAliasResultWithNulls,
    )


class ShowInterfacesAliasResult(TypedDict):
    """Aliases and status by interface."""

    interfaces: dict[InterfaceName, PortAlias]


@register(OS.ALCATEL_AOS, "show interfaces alias")
class ShowInterfacesAliasParser(
    BaseParser[ShowInterfacesAliasResult, "ShowInterfacesAliasResultWithNulls"]
):
    """Parse 'show interfaces alias'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesAliasResult:
        """Parse the output of 'show interfaces alias'."""
        _, cuts, rows = table(lines(output, cls.command, aligned=True), HEADING)
        result = ShowInterfacesAliasResult(interfaces={})
        for row in alias_rows(rows):
            name, entry = alias_row(row, cuts)
            insert(result["interfaces"], name, entry, row)
        return result
