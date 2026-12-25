"""CISP status for an IOS-XE interface."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cisp_interface import ShowCispInterfaceResultWithNulls


class CispInterface(TypedDict):
    """Version, local and peer modes, and role-specific state."""

    version: NotRequired[int]
    mode: NotRequired[str]
    peer_mode: NotRequired[str]
    auth_state: NotRequired[str]
    supp_state: NotRequired[str]


class ShowCispInterfaceResult(TypedDict):
    """CISP status by interface."""

    interfaces: dict[InterfaceName, CispInterface]


@register(
    OS.CISCO_IOSXE,
    rf"show cisp interface (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show cisp interface <interface>",
)
class ShowCispInterfaceParser(
    BaseParser[ShowCispInterfaceResult, "ShowCispInterfaceResultWithNulls"]
):
    """Parse 'show cisp interface'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCispInterfaceResult:
        """Collect the fields printed for the current CISP role."""
        lines = Lines(command_body(output, "show cisp interface .+"))
        name = lines.expect(r"CISP Status for interface (\S+)")[1]
        interface = canonical_interface_name(name, os=OS.CISCO_IOSXE)
        lines.expect("-+")
        fields: dict[str, str | int] = {}
        while lines.rows:
            row = lines.expect(
                r"(Version|Mode|Peer Mode|Auth State|Supp State):\s+(.+)"
            )
            key = row[1].lower().replace(" ", "_")
            if not has_value(row[2]):
                continue
            if key == "version" and not row[2].isdecimal():
                raise ValueError(f"Invalid version: {row[0]}")
            add(fields, key, int(row[2]) if key == "version" else row[2], row[0])
        if not fields:
            raise ValueError("No CISP status fields")
        return {"interfaces": {interface: cast(CispInterface, fields)}}
