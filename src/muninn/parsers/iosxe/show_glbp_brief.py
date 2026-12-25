"""Parse IOS-XE show glbp brief."""

import re
from collections.abc import Callable
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._etherchannel import VALUE
from ._fields import add, cli_lines
from ._lag import columns, interface, present
from ._mpls import PLACEHOLDER
from ._switching_ports import port_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_glbp_brief import ShowGlbpBriefResultWithNulls

GroupId = Annotated[str, SchemaDoc("GLBP group number.")]
ForwarderId = Annotated[str, SchemaDoc("GLBP forwarder number.")]


class GlbpStatus(TypedDict, total=False):
    """Status of a virtual gateway or forwarder."""

    priority: int
    state: str
    address: str
    active_router: str
    standby_router: str


class GlbpGroup(TypedDict, total=False):
    """Virtual gateway and its numbered forwarders."""

    gateway: GlbpStatus
    forwarders: dict[ForwarderId, GlbpStatus]


class ShowGlbpBriefResult(TypedDict):
    """GLBP groups on each interface."""

    interfaces: dict[InterfaceName, dict[GroupId, GlbpGroup]]


_ROW = re.compile(
    rf"({INTERFACE_NAME})\s+(\d+)\s+{VALUE}\s+{VALUE}\s+"
    rf"(\S+(?: \S+)*?)\s+({IPV4_ADDRESS}|{MAC_ADDRESS}|{PLACEHOLDER})\s+"
    rf"{VALUE}\s+{VALUE}"
)
_FIELDS: dict[str, Callable[[str], object]] = {
    "priority": int,
    "state": str,
    "address": str,
    "active_router": str,
    "standby_router": str,
}


@register(OS.CISCO_IOSXE, "show glbp brief")
class ShowGlbpBriefParser(
    BaseParser[ShowGlbpBriefResult, "ShowGlbpBriefResultWithNulls"]
):
    """Parse show glbp brief."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.FHRP, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowGlbpBriefResult:
        """Use the unnumbered forwarder column to identify gateway rows."""
        interfaces: dict[str, dict[str, GlbpGroup]] = {}
        header = (
            "Interface",
            "Grp",
            "Fwd",
            "Pri",
            "State",
            "Address",
            "Active router",
            "Standby router",
        )
        for row in port_rows(cli_lines(output, aligned=True), header, _ROW):
            group = interfaces.setdefault(interface(row[1]), {}).setdefault(row[2], {})
            status = cast(GlbpStatus, columns(row[0], list(row.groups()[3:]), _FIELDS))
            if not present(row[3]):
                if "gateway" in group:
                    raise ValueError(f"Duplicate gateway: {row[0]}")
                group["gateway"] = status
            elif row[3].isdecimal():
                add(group.setdefault("forwarders", {}), row[3], status, row[0])
            else:
                raise ValueError(f"Invalid forwarder: {row[0]}")
        if not interfaces:
            raise ValueError("Missing GLBP groups")
        return {"interfaces": interfaces}
