"""Parse 'show exclusionlist' on Cisco AireOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import cells, lines, match, put, table
from muninn.patterns import MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_exclusionlist import (
        ShowExclusionlistResultWithNulls,
    )


ClientMac = Annotated[str, SchemaDoc("Client MAC address.")]


class DisabledClient(TypedDict, total=False):
    """Optional reason for manual exclusion."""

    description: str


class ShowExclusionlistResult(TypedDict):
    """Disabled clients and dynamically excluded clients."""

    manually_disabled_clients: dict[ClientMac, DisabledClient]
    dynamically_excluded_clients: NotRequired[list[str]]


@register(OS.CISCO_AIREOS, "show exclusionlist")
class ShowExclusionlistParser(
    BaseParser[ShowExclusionlistResult, "ShowExclusionlistResultWithNulls"]
):
    """Parse 'show exclusionlist'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.WIRELESS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowExclusionlistResult:
        """Read the manual list and the explicit dynamic exclusion report."""
        rows = table(lines(output), "Manually Disabled Clients")
        empty = False
        clients: dict[str, DisabledClient] = {}
        for row in table(rows, "MAC Address Description"):
            if empty:
                raise ValueError(f"Unexpected row after dynamic exclusions: {row}")
            if row.strip() == "No dynamically excluded clients.":
                empty = True
                continue
            entry = match(rf"({MAC_ADDRESS_COLON})(?:\s+(.+))?", row)
            values = cells(row, ("description",), (entry[2],))
            put(clients, entry[1], cast(DisabledClient, values), row)
        if not clients:
            raise ValueError("Missing manual exclusions")
        result = ShowExclusionlistResult(manually_disabled_clients=clients)
        if empty:
            result["dynamically_excluded_clients"] = []
        return result
