"""Parse IOS-XE remote PHY IPv6 addresses and interface roles."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, is_placeholder
from muninn.parsers.iosxe._isis import aligned_row
from muninn.parsers.iosxe._security import IP_ADDRESS, PLACEHOLDER, Lines
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cable_rpd_ipv6 import ShowCableRpdIpv6ResultWithNulls

RpdMac = Annotated[str, SchemaDoc("RPD MAC address.")]


class RpdLink(TypedDict, total=False):
    """One primary or auxiliary connection, including any state markers."""

    state: str
    role: str
    ha: str
    auth: str
    ip_address: str


class ShowCableRpdIpv6Result(TypedDict):
    """RPD connections by MAC address and interface."""

    rpds: dict[RpdMac, dict[InterfaceName, RpdLink]]


_ROW = re.compile(
    rf"({MAC_ADDRESS})\s+({INTERFACE_NAME})\s+({CELL})\s+({CELL})\s+({CELL})"
    rf"\s+(?!{IP_ADDRESS}\s)({CELL})\s+({IP_ADDRESS}|{PLACEHOLDER})"
)


def _link(row: re.Match[str]) -> RpdLink:
    link = RpdLink()
    if not is_placeholder(row[3]):
        link["state"] = row[3]
    if not is_placeholder(row[4]):
        link["role"] = row[4]
    if not is_placeholder(row[5]):
        link["ha"] = row[5]
    if not is_placeholder(row[6]):
        link["auth"] = row[6]
    if not is_placeholder(row[7]):
        link["ip_address"] = row[7]
    return link


@register(
    OS.CISCO_IOSXE,
    r"show cable rpd slot (?P<slot>\d+) ipv6",
    doc_template="show cable rpd slot <slot> ipv6",
)
@register(
    OS.CISCO_IOSXE,
    r"show cable rpd (?P<rpd>[^\s|]+) ipv6",
    doc_template="show cable rpd <rpd> ipv6",
)
@register(OS.CISCO_IOSXE, "show cable rpd ipv6")
class ShowCableRpdIpv6Parser(
    BaseParser[ShowCableRpdIpv6Result, "ShowCableRpdIpv6ResultWithNulls"]
):
    """Parse all RPDs or the connections selected by address, port, or slot."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowCableRpdIpv6Result:
        """Keep each link when a MAC address appears on several ports."""
        lines = Lines(output, r"show cable rpd (?:slot \d+ |\S+ )?ipv6")
        header = lines.expect(
            r"MAC Address\s+I/F\s+State\s+Role\s+HA\s+Auth\s+IP Address"
        )[0]
        starts = [
            header.index(label)
            for label in ("MAC", "I/F", "State", "Role", "HA", "Auth", "IP Address")
        ]
        rpds: dict[str, dict[str, RpdLink]] = {}
        while lines.rows and not lines.next_line.startswith("! ="):
            line = lines.rows.popleft()
            if (
                re.fullmatch(rf"{MAC_ADDRESS}\s+{INTERFACE_NAME}", line)
                and len(line) >= starts[2]
            ):
                line += " " + lines.expect(rf"(?!{MAC_ADDRESS}\s).+")[0]
            row = (
                _ROW.fullmatch(line)
                or _ROW.fullmatch(aligned_row(line, _ROW, starts))
                or _ROW.fullmatch(line + " -")
            )
            if not row or len(line.split()) < 3:
                raise ValueError(f"Invalid RPD connection: {line}")
            port = canonical_interface_name(row[2], os=OS.CISCO_IOSXE)
            add(rpds.setdefault(row[1], {}), port, _link(row), line)
        lines.take(
            r"! = PTP clock out of phaselock occurred, \^ = Default password in use"
        )
        lines.finish()
        if not rpds:
            raise ValueError("Missing RPD connections")
        return {"rpds": rpds}
