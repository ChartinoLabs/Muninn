"""Parse 'interface lte apn print terse' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._print_rows import named_rows, print_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.interface_lte_apn_print_terse import (
        InterfaceLteApnPrintTerseResultWithNulls,
    )


ProfileName = Annotated[str, SchemaDoc("LTE APN profile name.")]


class ApnProfile(TypedDict):
    """APN, address family, authentication, and route settings."""

    flags: NotRequired[list[str]]
    apn: NotRequired[str]
    use_peer_dns: bool
    use_network_apn: bool
    add_default_route: bool
    default_route_distance: NotRequired[int]
    ip_type: str
    authentication: str


class InterfaceLteApnPrintTerseResult(TypedDict):
    """LTE settings by APN profile name."""

    profiles: dict[ProfileName, ApnProfile]


@register(OS.MIKROTIK_ROUTEROS, "interface lte apn print terse without-paging")
@register(OS.MIKROTIK_ROUTEROS, "interface lte apn print terse")
class InterfaceLteApnPrintTerseParser(
    BaseParser[
        InterfaceLteApnPrintTerseResult, "InterfaceLteApnPrintTerseResultWithNulls"
    ]
):
    """Read LTE APN profiles."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.WIRELESS}
    )

    @classmethod
    def parse(cls, output: str) -> InterfaceLteApnPrintTerseResult:
        """Parse 'interface lte apn print terse' output."""
        return {"profiles": named_rows(print_rows(output), ApnProfile)}
