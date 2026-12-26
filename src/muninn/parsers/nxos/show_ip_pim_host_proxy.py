"""Parse 'show ip pim host-proxy' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._routing import insert, interface_name, lines_of
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_pim_host_proxy import (
        ShowIpPimHostProxyResultWithNulls,
    )


class ShowIpPimHostProxyResult(TypedDict):
    """Host proxy type code by interface."""

    interfaces: dict[InterfaceName, str]


_PROXY = re.compile(rf"({INTERFACE_NAME})\(([^()\s]+)\)")


@register(OS.CISCO_NXOS, "show ip pim host-proxy")
class ShowIpPimHostProxyParser(
    BaseParser[ShowIpPimHostProxyResult, "ShowIpPimHostProxyResultWithNulls"]
):
    """Parse 'show ip pim host-proxy' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpPimHostProxyResult:
        """Parse 'show ip pim host-proxy' output."""
        rows = lines_of(output)
        if not rows or rows[0] != "PIM host proxy interfaces":
            raise ValueError(f"Expected PIM host proxy heading: {rows[:1]}")
        interfaces: dict[str, str] = {}
        for row in rows[1:]:
            if row == "Type: SG - Host SG Proxy, H - Host Proxy" or re.fullmatch(
                "=+", row
            ):
                continue
            for token in row.split():
                if not (match := _PROXY.fullmatch(token)):
                    raise ValueError(f"Invalid host proxy: {row}")
                insert(interfaces, interface_name(match[1]), match[2], row)
        if not interfaces:
            raise ValueError("Missing PIM host proxy interfaces")
        return {"interfaces": interfaces}
