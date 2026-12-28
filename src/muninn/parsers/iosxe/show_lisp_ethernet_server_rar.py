"""Parse IOS-XE LISP reverse address-resolution tables."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fields import add, blocks, is_placeholder
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

from ._lisp_reports import IID, ROUTER
from ._lisp_resolution import HardwareAddress, resolution_tables
from ._lisp_tables import InstanceId, RouterId
from ._security import IP_ADDRESS as IP

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ethernet_server_rar import (
        LispReverseAddressResolutionResultWithNulls,
    )


class ReverseTable(TypedDict):
    """Hosts by hardware address or the instance's status message."""

    hardware_addresses: NotRequired[dict[HardwareAddress, list[str]]]
    message: NotRequired[str]


class LispReverseAddressResolutionResult(TypedDict):
    """Reverse address tables by router and instance."""

    routers: dict[RouterId, dict[InstanceId, ReverseTable]]


def _hosts(rows: list[str]) -> dict[str, list[str]]:
    if not rows or " ".join(rows[0].split()) != "Hardware Address Host Address":
        raise ValueError(f"Expected hardware and host address columns: {rows[:1]}")
    hosts: dict[str, list[str]] = {}
    for m, body in blocks(
        rows[1:], rf"({MAC_ADDRESS}/\d+)(?:\s+({IP}|{PLACEHOLDER}))?"
    ):
        addresses = [m[2]] if m[2] and not is_placeholder(m[2]) else []
        for row in body:
            if not re.fullmatch(IP, row) or row in addresses:
                raise ValueError(f"Invalid or duplicate host address: {row}")
            addresses.append(row)
        add(hosts, m[1], addresses, m[0])
    if not hosts:
        raise ValueError("Missing hardware address rows")
    return hosts


@register(
    OS.CISCO_IOSXE,
    rf"show lisp all {IID} ethernet server reverse-address-resolution",
    doc_template="show lisp all instance-id <instance-id> ethernet server "
    "reverse-address-resolution",
)
@register(
    OS.CISCO_IOSXE,
    rf"{ROUTER} ethernet server reverse-address-resolution",
    doc_template=(
        "show lisp [<lisp-id>] instance-id <instance-id>"
        " ethernet server reverse-address-resolution"
    ),
)
class ShowLispReverseAddressResolutionParser(
    BaseParser[
        LispReverseAddressResolutionResult,
        "LispReverseAddressResolutionResultWithNulls",
    ]
):
    """Parse LISP reverse address-resolution tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> LispReverseAddressResolutionResult:
        """Read reverse address-resolution tables."""
        result = LispReverseAddressResolutionResult(routers={})
        for router, iid, rows, message in resolution_tables(output, reverse=True):
            table = (
                ReverseTable(message=message)
                if message
                else ReverseTable(hardware_addresses=_hosts(rows))
            )
            add(
                result["routers"].setdefault(router, {}), iid, table, message or rows[0]
            )
        return result
