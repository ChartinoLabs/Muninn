"""Parse 'ip hotspot ip-binding print terse' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._print_rows import mac_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.ip_hotspot_ip_binding_print_terse import (
        IpHotspotIpBindingPrintTerseResultWithNulls,
    )


ClientMac = Annotated[str, SchemaDoc("MAC address of the hotspot client.")]


class Binding(TypedDict):
    """Server, address translation, and binding type."""

    flags: NotRequired[list[str]]
    comment: NotRequired[str]
    server: str
    address: NotRequired[str]
    to_address: NotRequired[str]
    type: NotRequired[str]


class IpHotspotIpBindingPrintTerseResult(TypedDict):
    """Hotspot bindings by client MAC address."""

    bindings: dict[ClientMac, Binding]


@register(OS.MIKROTIK_ROUTEROS, "ip hotspot ip-binding print terse without-paging")
@register(OS.MIKROTIK_ROUTEROS, "ip hotspot ip-binding print terse")
class IpHotspotIpBindingPrintTerseParser(
    BaseParser[
        IpHotspotIpBindingPrintTerseResult,
        "IpHotspotIpBindingPrintTerseResultWithNulls",
    ]
):
    """Read hotspot bindings by client MAC address."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.AAA, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> IpHotspotIpBindingPrintTerseResult:
        """Parse 'ip hotspot ip-binding print terse' output."""
        return {"bindings": mac_rows(output, Binding)}
