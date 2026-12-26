"""Parse IOS-XE LISP Ethernet address-resolution registrations."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

from ._lisp_reports import LOCATOR, NAME, NUMBERED_INSTANCE, ROUTER, VLAN
from ._lisp_resolution import HostRegistration, bindings, resolution_tables
from ._lisp_tables import InstanceId, RouterId, SiteName
from ._security import IP_ADDRESS as IP

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ethernet_server_address_resolution_detail import (
        LispAddressResolutionDetailResultWithNulls,
    )


class LispAddressResolutionDetailResult(TypedDict):
    """Host registrations by router, instance, site, and host prefix."""

    routers: dict[
        RouterId, dict[InstanceId, dict[SiteName, dict[Prefix, HostRegistration]]]
    ]


@register(
    OS.CISCO_IOSXE,
    rf"{VLAN} ethernet server address-resolution (?:detail|(?P<eid>{IP}(?:/\d+)?))",
    doc_template=(
        "show lisp eid-table vlan <vlan>"
        " ethernet server address-resolution {detail | <eid>}"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp locator-table vrf (?P<vrf>{NAME}) {NUMBERED_INSTANCE}"
    rf" ethernet server address-resolution (?P<eid>{IP}(?:/\d+)?)",
    doc_template=(
        "show lisp locator-table vrf <vrf> instance-id <instance-id>"
        " ethernet server address-resolution <eid>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"{LOCATOR} ethernet server address-resolution (?:detail|(?P<eid>{IP}(?:/\d+)?))",
    doc_template=(
        "show lisp locator-table <locator-table> instance-id <instance-id>"
        " ethernet server address-resolution {detail | <eid>}"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp (?P<lisp_id>\d+) {NUMBERED_INSTANCE} ethernet server "
    rf"address-resolution detail",
    doc_template=(
        "show lisp <lisp-id> instance-id <instance-id>"
        " ethernet server address-resolution detail"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"{ROUTER} ethernet server address-resolution (?P<eid>{IP}(?:/\d+)?)",
    doc_template=(
        "show lisp [<lisp-id>] instance-id <instance-id>"
        " ethernet server address-resolution <eid>"
    ),
)
class ShowLispAddressResolutionDetailParser(
    BaseParser[
        LispAddressResolutionDetailResult, "LispAddressResolutionDetailResultWithNulls"
    ]
):
    """Parse LISP Ethernet address-resolution registrations."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> LispAddressResolutionDetailResult:
        """Read Ethernet address-resolution registrations."""
        result = LispAddressResolutionDetailResult(routers={})
        for router, iid, rows, _ in resolution_tables(output, reverse=False):
            sites: dict[str, dict[str, HostRegistration]] = {}
            for site, address, entry in bindings(rows, reverse=False):
                sites.setdefault(site, {})[address] = cast(HostRegistration, entry)
            add(result["routers"].setdefault(router, {}), iid, sites, rows[0])
        return result
