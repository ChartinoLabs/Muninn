"""CISP client tables on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import PLACEHOLDER, Lines, has_value
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cisp_clients import ShowCispClientsResultWithNulls

Role = Annotated[str, SchemaDoc("CISP role in the client table heading.")]
ClientMac = Annotated[str, SchemaDoc("Client MAC address.")]


class CispClient(TypedDict):
    """Client attachment on a VLAN."""

    interface: NotRequired[str]


class ShowCispClientsResult(TypedDict):
    """Client tables by role, MAC address, and VLAN."""

    clients: dict[Role, dict[ClientMac, dict[VlanId, CispClient]]]


@register(OS.CISCO_IOSXE, "show cisp clients")
class ShowCispClientsParser(
    BaseParser[ShowCispClientsResult, "ShowCispClientsResultWithNulls"]
):
    """Parse 'show cisp clients'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCispClientsResult:
        """Keep the explicitly empty role tables."""
        lines = Lines(command_body(output, "show cisp clients"))
        result: ShowCispClientsResult = {"clients": {}}
        while lines.rows:
            header = lines.expect(r"(\S+) Client Table(:| is Empty)")
            clients: dict[str, dict[str, CispClient]] = {}
            add(result["clients"], header[1], clients, header[0])
            if header[2] == " is Empty":
                continue
            lines.expect("-+")
            lines.expect(r"MAC Address\s+VLAN\s+Interface")
            lines.expect("-+")
            while row := lines.take(
                rf"({MAC_ADDRESS})\s+(\d+)(?:\s+({INTERFACE_NAME}|{PLACEHOLDER}))?"
            ):
                client: CispClient = {}
                if row[3] and has_value(row[3]):
                    client["interface"] = canonical_interface_name(
                        row[3], os=OS.CISCO_IOSXE
                    )
                add(
                    clients.setdefault(row[1], {}),
                    row[2],
                    client,
                    row[0],
                )
            if not clients:
                raise ValueError(f"Missing CISP client rows: {lines.next_line}")
        if not result["clients"]:
            raise ValueError("No CISP client tables")
        return result
