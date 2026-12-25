"""Parse IOS-XE 'show etherchannel <group> detail' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._etherchannel import (
    VALUE,
    FieldRows,
    MemberPort,
    PortChannel,
    member_port,
    port_channels,
    read_fields,
)
from muninn.parsers.iosxe._fields import add, blocks
from muninn.parsers.iosxe._lag import interface, lag_lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_etherchannel_detail import (
        ShowEtherchannelDetailResultWithNulls,
    )


class ShowEtherchannelDetailResult(TypedDict, total=False):
    """Group settings, individual member ports, and aggregators."""

    group_state: str
    num_ports: int
    max_ports: int
    num_port_channels: int
    max_port_channels: int
    protocol: str
    minimum_links: int
    ports: dict[InterfaceName, MemberPort]
    port_channels: dict[InterfaceName, PortChannel]


_GROUP: FieldRows = {
    r"Group state\s*=\s*(.+)": {"group_state": str},
    rf"Ports:\s*{VALUE}\s+Maxports\s*=\s*{VALUE}": {
        "num_ports": int,
        "max_ports": int,
    },
    rf"Port-channels:\s*{VALUE}\s+Max Port-channels\s*=\s*{VALUE}": {
        "num_port_channels": int,
        "max_port_channels": int,
    },
    r"Protocol:\s*(.+)": {"protocol": str},
    rf"Minimum Links:\s*{VALUE}": {"minimum_links": int},
}


def _ports(lines: list[str]) -> dict[str, MemberPort]:
    ports: dict[str, MemberPort] = {}
    for header, body in blocks(lines, rf"Port:\s+({INTERFACE_NAME})"):
        add(ports, interface(header[1]), member_port(body), header[0])
    if not ports:
        raise ValueError("Missing group ports")
    return ports


@register(
    OS.CISCO_IOSXE,
    r"show etherchannel (?P<group>\d+) detail",
    doc_template="show etherchannel <group> detail",
)
class ShowEtherchannelDetailParser(
    BaseParser[ShowEtherchannelDetailResult, "ShowEtherchannelDetailResultWithNulls"]
):
    """Parse 'show etherchannel <group> detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowEtherchannelDetailResult:
        """Read the group summary and each reported section."""
        rows = lag_lines(output)
        data: dict[str, object] = {}
        seen: set[str] = set()
        headings = {
            "Ports in the group:": "ports",
            "Port-channels in the group:": "port_channels",
        }
        while rows and rows[0] not in headings:
            read_fields(rows.pop(0), _GROUP, data, seen)
        for header, body in blocks(rows, r"(?:Ports|Port-channels) in the group:"):
            key = headings[header[0]]
            add(
                data,
                key,
                _ports(body) if key == "ports" else port_channels(body),
                header[0],
            )
        if not data:
            raise ValueError("Missing EtherChannel group data")
        return cast(ShowEtherchannelDetailResult, data)
