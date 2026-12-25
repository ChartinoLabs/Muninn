"""Parse IOS-XE show dot1x all summary output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import ClientMac, Lines, is_reported
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_dot1x_all_summary import (
        ShowDot1xAllSummaryResultWithNulls,
    )

Pae = Annotated[str, SchemaDoc("Port access entity role.")]


class Client(TypedDict):
    """Authorization status for one client."""

    status: NotRequired[str]


class ShowDot1xAllSummaryResult(TypedDict):
    """Clients grouped by interface and PAE."""

    interfaces: dict[InterfaceName, dict[Pae, dict[ClientMac, Client]]]


_ROW = (
    rf"(?:(?:({INTERFACE_NAME})(?:\s+|(?=[A-Za-z]))|(?!{INTERFACE_NAME}\s))"
    rf"(\S+)\s+)?({MAC_ADDRESS})(?:\s+(.+))?"
)


@register(OS.CISCO_IOSXE, "show dot1x all summary")
class ShowDot1xAllSummaryParser(
    BaseParser[ShowDot1xAllSummaryResult, "ShowDot1xAllSummaryResultWithNulls"]
):
    """Parse show dot1x all summary on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDot1xAllSummaryResult:
        """Carry the interface and PAE forward on continuation rows."""
        lines = Lines(output, cls.command)
        lines.expect(r"Interface\s+PAE\s+Client\s+Status")
        lines.expect("-+")
        result = ShowDot1xAllSummaryResult(interfaces={})
        interface = pae = None
        while lines.next_line:
            row = lines.client(_ROW)
            if not row:
                raise ValueError(f"Invalid dot1x client: {lines.next_line}")
            if row[1]:
                interface = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            if row[2]:
                pae = row[2]
            if not interface or not pae:
                raise ValueError(f"Missing interface or PAE: {row[0]}")
            clients = result["interfaces"].setdefault(interface, {}).setdefault(pae, {})
            if row[3] in clients:
                raise ValueError(f"Duplicate client: {row[0]}")
            clients[row[3]] = (
                Client(status=row[4]) if row[4] and is_reported(row[4]) else Client()
            )
        if not result["interfaces"]:
            raise ValueError("No dot1x clients")
        return result
