"""Parse Huawei VRP 'display nat server' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import (
    blocks,
    count,
    fields,
    insert,
    lines,
    port_name,
    totals,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_nat_server import (
        DisplayNatServerResultWithNulls,
    )


GlobalIp = Annotated[str, SchemaDoc("Global address or current-interface keyword.")]
GlobalPort = Annotated[str, SchemaDoc("Global port number.")]
ProtocolNumber = Annotated[str, SchemaDoc("IP protocol number.")]


class Server(TypedDict):
    """Address and port translation for a single protocol."""

    protocol: str
    global_service: NotRequired[str]
    real_ip: NotRequired[str]
    inside_ip: str
    inside_port: NotRequired[int]
    inside_service: NotRequired[str]
    acl_number: NotRequired[int]
    vrrp_id: NotRequired[str]
    description: NotRequired[str]


Servers = dict[
    InterfaceName, dict[GlobalIp, dict[GlobalPort, dict[ProtocolNumber, Server]]]
]


class DisplayNatServerResult(TypedDict, total=False):
    """Static mappings by interface, global address, port and protocol."""

    interfaces: Servers
    vpn_instances: dict[VrfName, Servers]
    total: int


_GLOBAL = re.compile(
    r"Global IP/Port\s*:\s*([^/ ]+)/(\d+)(?:\((\S+?)\))?"
    r"(?: \(Real IP\s*:\s*(\S+)\))?"
)
_LABELS = {
    "Inside IP/Port": "inside",
    "Protocol": "protocol",
    "VPN instance-name": "vpn",
    "Acl number": "acl_number",
    "Vrrp id": "vrrp_id",
    "Description": "description",
}


def _server(
    result: DisplayNatServerResult, port: str, header: re.Match[str], rows: list[str]
) -> None:
    values = fields(
        [re.sub(r":\s*----$", ":", row) for row in rows],
        _LABELS,
        numbers=("acl_number",),
    )
    inside = re.fullmatch(
        r"([^/ ]+)/([^() ]+)(?:\((\S+)\))?", str(values.pop("inside", ""))
    )
    protocol = re.fullmatch(r"(\d+)\((\S+)\)", str(values.pop("protocol", "")))
    if not inside or not protocol:
        raise ValueError(f"Invalid NAT server: {rows}")
    if "vpn" in values:
        tables = result.setdefault("vpn_instances", {}).setdefault(
            str(values.pop("vpn")), {}
        )
    else:
        tables = result.setdefault("interfaces", {})
    entry = cast(Server, values)
    entry["protocol"] = protocol[2]
    entry["inside_ip"] = inside[1]
    if (number := count(inside[2], str(rows))) is not None:
        entry["inside_port"] = number
    if populated(inside[3]):
        entry["inside_service"] = inside[3]
    if populated(header[3]):
        entry["global_service"] = header[3]
    if populated(header[4]):
        entry["real_ip"] = header[4]
    ports = tables.setdefault(port, {}).setdefault(header[1], {})
    insert(ports.setdefault(header[2], {}), protocol[1], entry, header[0])


@register(OS.HUAWEI_VRP, "display nat server")
class DisplayNatServerParser(
    BaseParser[DisplayNatServerResult, "DisplayNatServerResultWithNulls"]
):
    """Parse 'display nat server'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.NAT, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayNatServerResult:
        """Parse the output of 'display nat server'."""
        rows = lines(output)
        if rows[0] != "Nat Server Information:":
            raise ValueError(f"Missing NAT heading: {rows[0]}")
        result = cast(DisplayNatServerResult, totals(rows[-1], ("Total",)))
        for match, data in blocks(rows[1:-1], re.compile(r"Interface\s*:\s*(\S+)")):
            port = port_name(match[1], match[0])
            if not data:
                raise ValueError(f"Missing server: {match[0]}")
            for header, server in blocks(data, _GLOBAL):
                _server(result, port, header, server)
        return result
