"""Parse IOS-XE show mab all details output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import ClientMac, Lines
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mab_all_details import ShowMabAllDetailsResultWithNulls


class MabClient(TypedDict):
    """Session details for one client."""

    session_id: NotRequired[str]
    mab_sm_state: NotRequired[str]
    authen_status: NotRequired[str]


class MabInterface(TypedDict):
    """MAC authentication bypass setting and reported clients."""

    mac_auth_bypass: NotRequired[str]
    clients: NotRequired[dict[ClientMac, MabClient]]


class ShowMabAllDetailsResult(TypedDict):
    """MAB details by interface."""

    interfaces: dict[InterfaceName, MabInterface]


def _clients(lines: Lines) -> dict[str, MabClient]:
    clients: dict[str, MabClient] = {}
    lines.expect("-+")
    while row := lines.take(rf"My Client MAC\s*=\s*({MAC_ADDRESS})"):
        if row[1] in clients:
            raise ValueError(f"Duplicate client: {row[0]}")
        client = MabClient()
        if session := lines.value(r"My Session ID\s*=\s*(.+)"):
            client["session_id"] = session
        if state := lines.value(r"My MAB SM state\s*=\s*(.+)"):
            client["mab_sm_state"] = state
        if status := lines.value(r"My Authen Status\s*=\s*(.+)"):
            client["authen_status"] = status
        clients[row[1]] = client
    if not clients:
        raise ValueError(f"Expected a MAB client, got: {lines.next_line}")
    return clients


@register(OS.CISCO_IOSXE, "show mab all details")
class ShowMabAllDetailsParser(
    BaseParser[ShowMabAllDetailsResult, "ShowMabAllDetailsResultWithNulls"]
):
    """Parse show mab all details on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowMabAllDetailsResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        result = ShowMabAllDetailsResult(interfaces={})
        while lines.next_line:
            header = lines.expect(rf"MAB details for ({INTERFACE_NAME})")
            interface = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
            if interface in result["interfaces"]:
                raise ValueError(f"Duplicate interface: {header[0]}")
            lines.expect("-+")
            entry = MabInterface()
            if setting := lines.value(r"Mac-Auth-Bypass\s*=\s*(.+)"):
                entry["mac_auth_bypass"] = setting
            if lines.take("MAB Client List Is Empty"):
                entry["clients"] = {}
            elif lines.take("MAB Client List"):
                entry["clients"] = _clients(lines)
            if not entry:
                raise ValueError(
                    f"Missing MAB details for {interface}: {lines.next_line}"
                )
            result["interfaces"][interface] = entry
        return result
