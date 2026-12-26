"""Parse IOS-XE 'show platform software urpf fp active configuration' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME, SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import is_placeholder, sparse_row
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_urpf_configuration import (
        ShowPlatformSoftwareUrpfConfigurationResultWithNulls,
    )


class InterfaceEntry(TypedDict, total=False):
    """Interface index, uRPF flags, and access list binding."""

    index: int
    flags: list[str]
    acl: str
    acl_binding_aom_id: int


class FamilyEntry(TypedDict):
    """Interfaces in the reported address family."""

    interfaces: dict[InterfaceName, InterfaceEntry]


class ShowPlatformSoftwareUrpfConfigurationResult(TypedDict):
    """Forwarding Manager uRPF configuration by address family."""

    address_families: dict[AddressFamily, FamilyEntry]


@register(
    OS.CISCO_IOSXE,
    r"show platform software urpf fp active configuration (?P<address_family>[^\s|]+) "
    rf"interface (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show platform software urpf fp active configuration "
    "<address-family> interface <interface>",
)
class ShowPlatformSoftwareUrpfConfigurationParser(
    BaseParser[
        ShowPlatformSoftwareUrpfConfigurationResult,
        "ShowPlatformSoftwareUrpfConfigurationResultWithNulls",
    ]
):
    """Parse 'show platform software urpf fp active configuration' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ROUTING, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareUrpfConfigurationResult:
        """Keep the displayed interface name even when the CLI truncates it."""
        lines = Lines(
            output,
            r"show platform software urpf fp active configuration \S+ interface .+",
        )
        family = lines.expect(
            r"Forwarding Manager uRPF (\S+) Configuration on Interface"
        )[1]
        header = lines.expect(r"Interface\s+(Index)\s+(FLAGS)")
        lines.expect(SEPARATOR_DASH)
        if lines.rows:
            lines.rows[0] = sparse_row(
                lines.next_line, (header.start(1) - 1, header.start(2) - 1)
            )
        row = lines.client(rf"({INTERFACE_NAME}\.?)\s+{NUMBER}(?:\s+(.+))?")
        if not row:
            raise ValueError(f"Invalid uRPF interface: {lines.next_line}")
        name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
        entry = InterfaceEntry()
        if row[2]:
            entry["index"] = int(row[2])
        if row[3] and not is_placeholder(row[3]):
            entry["flags"] = [flag.strip() for flag in row[3].split(",")]
        if acl := lines.value(r"ACL:\s*(.*)"):
            entry["acl"] = acl
        if (binding := lines.number(r"ACL Binding AOM id:\s*(.*)")) is not None:
            entry["acl_binding_aom_id"] = binding
        lines.finish()
        return {"address_families": {family: {"interfaces": {name: entry}}}}
