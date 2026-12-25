"""Parse IOS-XE show mab all summary output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import ClientMac, Lines, add_client, is_reported
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mab_all_summary import ShowMabAllSummaryResultWithNulls


class MabClient(TypedDict):
    """Authentication status of one MAB client."""

    authen_status: NotRequired[str]


class ShowMabAllSummaryResult(TypedDict):
    """MAB clients by interface and MAC address."""

    interfaces: dict[InterfaceName, dict[ClientMac, MabClient]]


@register(OS.CISCO_IOSXE, "show mab all summary")
class ShowMabAllSummaryParser(
    BaseParser[ShowMabAllSummaryResult, "ShowMabAllSummaryResultWithNulls"]
):
    """Parse show mab all summary on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowMabAllSummaryResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        lines.expect(r"Interface\s+Client MAC\s+Authen Status")
        lines.expect("-+")
        result = ShowMabAllSummaryResult(interfaces={})
        while lines.next_line:
            row = lines.client(rf"({INTERFACE_NAME})\s*({MAC_ADDRESS})(?:\s+(.+))?")
            if not row:
                raise ValueError(f"Invalid MAB client: {lines.next_line}")
            entry = MabClient()
            if row[3] and is_reported(row[3]):
                entry["authen_status"] = row[3]
            add_client(result["interfaces"], row, entry)
        if not result["interfaces"]:
            raise ValueError("No MAB clients")
        return result
