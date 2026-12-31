"""Parse Brocade NetIron 'show ip interface' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.brocade_netiron._netiron_fields import (
    cells,
    columns,
    flag,
    heading,
    insert,
    lines,
    match,
    port,
)
from muninn.patterns import IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.brocade_netiron.show_ip_interface import (
        ShowIpInterfaceResultWithNulls,
    )


class IpInterface(TypedDict, total=False):
    """IP assignment and protocol status."""

    ip_address: str
    ok: bool
    method: str
    status: str
    protocol: str
    flag: str


class ShowIpInterfaceResult(TypedDict):
    """Interfaces by VRF and name."""

    vrfs: dict[VrfName, dict[InterfaceName, IpInterface]]


@register(OS.BROCADE_NETIRON, "show ip interface")
class ShowIpInterfaceParser(
    BaseParser[ShowIpInterfaceResult, "ShowIpInterfaceResultWithNulls"]
):
    """Parse 'show ip interface'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpInterfaceResult:
        """Parse the output of 'show ip interface'."""
        vrfs: dict[str, dict[str, IpInterface]] = {}
        rows = lines(output, cls.command)
        data = heading(rows, "Interface IP-Address OK? Method Status Protocol VRF FLAG")
        labels = ("IP-Address", "OK?", "Method", "Status", "Protocol", "VRF", "FLAG")
        ip_start = rows[0].index("IP-Address")
        offsets = tuple(rows[0].index(label) - ip_start for label in labels)
        for row in data:
            found = match(r"([a-zA-Z]+\s*\d+(?:/\d+)?)\s+(.+)", row)
            name = found[1]
            ip, ok, method, status, protocol, vrf, flags = columns(
                row,
                ip_start if found.start(2) == rows[0].index("OK?") else found.start(2),
                offsets,
            )
            if not populated(vrf) or (
                populated(ip) and not ip.isalpha() and not IPV4_ADDRESS_RE.fullmatch(ip)
            ):
                raise ValueError(f"Invalid IP interface: {row}")
            entry = cast(
                IpInterface,
                cells(
                    row,
                    ("ip_address", "method", "status", "protocol", "flag"),
                    (ip, method, status, protocol, flags),
                ),
            )
            if populated(ok):
                entry["ok"] = flag(ok, row, "yes", "no")
            insert(vrfs.setdefault(vrf, {}), port(name), entry, row)
        return {"vrfs": vrfs}
