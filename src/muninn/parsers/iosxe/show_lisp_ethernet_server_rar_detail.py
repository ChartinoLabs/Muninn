"""Parse IOS-XE LISP reverse address-resolution registrations."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._lisp_instance import ROUTER, InstanceId, RouterId, SiteName
from muninn.parsers.iosxe._lisp_resolution import (
    HardwareAddress,
    HardwareRegistration,
    bindings,
    resolution_tables,
)
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ethernet_server_rar_detail import (
        LispReverseAddressResolutionDetailResultWithNulls,
    )


class ReverseRegistrations(TypedDict):
    """Site bindings or the lookup message for this instance."""

    sites: NotRequired[dict[SiteName, dict[HardwareAddress, HardwareRegistration]]]
    message: NotRequired[str]


class LispReverseAddressResolutionDetailResult(TypedDict):
    """Reverse registrations by LISP router and instance."""

    routers: dict[RouterId, dict[InstanceId, ReverseRegistrations]]


@register(
    OS.CISCO_IOSXE,
    rf"{ROUTER} ethernet server reverse-address-resolution"
    rf" (?:detail|(?P<mac>{MAC_ADDRESS}(?:/\d+)?))",
    doc_template=(
        "show lisp [<lisp-id>] instance-id <instance-id>"
        " ethernet server reverse-address-resolution {detail | <mac>}"
    ),
)
class ShowLispReverseAddressResolutionDetailParser(
    BaseParser[
        LispReverseAddressResolutionDetailResult,
        "LispReverseAddressResolutionDetailResultWithNulls",
    ]
):
    """Parse LISP reverse address-resolution registrations."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> LispReverseAddressResolutionDetailResult:
        """Read reverse address-resolution registrations."""
        result = LispReverseAddressResolutionDetailResult(routers={})
        for router, iid, rows, message in resolution_tables(output, reverse=True):
            table = ReverseRegistrations()
            if message:
                table["message"] = message
            else:
                for site, address, entry in bindings(rows, reverse=True):
                    sites = table.setdefault("sites", {})
                    sites.setdefault(site, {})[address] = cast(
                        HardwareRegistration, entry
                    )
            add(
                result["routers"].setdefault(router, {}), iid, table, message or rows[0]
            )
        return result
