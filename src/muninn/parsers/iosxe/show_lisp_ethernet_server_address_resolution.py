"""Parse IOS-XE LISP ethernet server address-resolution output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

from ._lisp_reports import INSTANCE, check_scope, sections
from ._lisp_tables import InstanceId, RouterId
from ._security import IP_ADDRESS

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ethernet_server_address_resolution import (
        ShowLispEthernetServerAddressResolutionResultWithNulls,
    )


class ResolutionInstance(TypedDict):
    """Host-to-hardware bindings by L3 instance or a disabled table message."""

    l3_instances: NotRequired[dict[InstanceId, dict[Prefix, str]]]
    message: NotRequired[str]


class ShowLispEthernetServerAddressResolutionResult(TypedDict):
    """Address-resolution data by router and Ethernet instance ID."""

    routers: dict[RouterId, dict[InstanceId, ResolutionInstance]]


_HEADER = re.compile(r"Address-resolution data for router lisp (\d+) instance-id (\d+)")
_ROW = re.compile(rf"(\d+)\s+({IP_ADDRESS}/\d+)\s+({MAC_ADDRESS})")


def _bindings(lines: list[str]) -> ResolutionInstance:
    if (
        not lines
        or " ".join(lines[0].split()) != "L3 InstID Host Address Hardware Address"
    ):
        raise ValueError(f"Invalid address-resolution columns: {lines[:1]}")
    instances: dict[str, dict[str, str]] = {}
    for line in lines[1:]:
        if not (row := _ROW.fullmatch(line)):
            raise ValueError(f"Invalid address-resolution binding: {line}")
        add(instances.setdefault(row[1], {}), row[2], row[3], line)
    return ResolutionInstance(l3_instances=instances)


@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} ethernet server address-resolution",
    doc_template=(
        "show lisp [<lisp-id>] instance-id <instance-id>"
        " ethernet server address-resolution"
    ),
)
class ShowLispEthernetServerAddressResolutionParser(
    BaseParser[
        ShowLispEthernetServerAddressResolutionResult,
        "ShowLispEthernetServerAddressResolutionResultWithNulls",
    ]
):
    """Parse LISP ethernet server address-resolution reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispEthernetServerAddressResolutionResult:
        """Distinguish disabled instances from tables without bindings."""
        result = ShowLispEthernetServerAddressResolutionResult(routers={})
        for router, iid, lines in sections(
            output, heading=_HEADER.pattern, aligned=False
        ):
            if lines and (header := _HEADER.fullmatch(lines[0])):
                check_scope(router, iid, header[1], header[2], lines[0])
                router, iid = header[1], header[2]
                entry = _bindings(lines[1:])
            elif router and iid and lines == ["% EID table not enabled for MAC."]:
                entry = ResolutionInstance(message=lines[0])
            else:
                raise ValueError(f"Invalid address-resolution section: {lines[:2]}")
            add(
                result["routers"].setdefault(router, {}),
                iid,
                entry,
                f"router {router} IID {iid}",
            )
        return result
