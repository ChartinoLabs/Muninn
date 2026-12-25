"""Parse IOS-XE show issu clients output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_issu_clients import ShowIssuClientsResultWithNulls


ClientId = Annotated[str, SchemaDoc("ISSU client ID.")]


class Client(TypedDict):
    """Registered ISSU client."""

    client_name: str
    entity_count: NotRequired[int]


class ShowIssuClientsResult(TypedDict):
    """ISSU clients by ID and base client names."""

    clients: dict[ClientId, Client]
    base_clients: NotRequired[list[str]]


@register(OS.CISCO_IOSXE, "show issu clients")
class ShowIssuClientsParser(
    BaseParser[ShowIssuClientsResult, "ShowIssuClientsResultWithNulls"]
):
    """Parse show issu clients output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.REDUNDANCY, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIssuClientsResult:
        """Extract the reported values."""
        lines = Lines.from_rows(cli_lines(output))
        result = ShowIssuClientsResult(clients={})
        while row := lines.take(
            rf"Client_ID = (\d+),\s+Client_Name = (.+?),\s+Entity_Count = {NUMBER}"
        ):
            client = Client(client_name=row[2].strip())
            if row[3]:
                client["entity_count"] = int(row[3])
            add(result["clients"], row[1], client, row[0])
        if lines.take("Base Clients:"):
            result["base_clients"] = []
            while lines.rows:
                result["base_clients"].append(lines.expect("Client_Name = (.+)")[1])
        lines.finish()
        if not result["clients"]:
            raise ValueError("Missing ISSU clients")
        return result
