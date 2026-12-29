"""Parse Fortinet FortiOS 'get system interface physical' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import labeled_fields, populated
from muninn.parsers.fortinet_fortios._fortios_fields import insert, lines, match_row
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.fortinet_fortios.get_system_interface_physical import (
        GetSystemInterfacePhysicalResultWithNulls,
    )

HardwareGroup = Annotated[str, SchemaDoc("Interface group, such as onboard.")]


class Port(TypedDict, total=False):
    """Physical address configuration and link state."""

    mode: str
    ip: str
    netmask: str
    ipv6: str
    status: str
    speed_mbps: int | str
    duplex: str
    fec: str
    fec_cap: str


class GetSystemInterfacePhysicalResult(TypedDict):
    """Ports within each hardware group."""

    groups: dict[HardwareGroup, dict[InterfaceName, Port]]


def _port(rows: list[str]) -> Port:
    fields = labeled_fields(
        rows, {"mode", "ip", "ipv6", "status", "speed", "FEC", "FEC_cap"}
    )
    port = Port()
    for key, value in fields.items():
        if key == "ip":
            port["ip"], port["netmask"] = match_row(
                rf"({IPV4_ADDRESS})\s+({IPV4_ADDRESS})", value
            ).groups()
        elif key == "speed":
            speed, duplex = match_row(r"(\S+)(?: \(Duplex: (.+)\))?", value).groups()
            if speed.endswith("Mbps"):
                value = speed.removesuffix("Mbps")
                if populated(value):
                    port["speed_mbps"] = int(match_row(r"\d+", value)[0])
            elif populated(speed):
                port["speed_mbps"] = match_row(r"[a-zA-Z][\w-]*", speed)[0]
            if populated(duplex):
                port["duplex"] = duplex
        else:
            cast(dict, port)[key.lower()] = value
    if not port:
        raise ValueError(f"No physical port details: {rows}")
    return port


@register(OS.FORTINET_FORTIOS, "get system interface physical")
class GetSystemInterfacePhysicalParser(
    BaseParser[
        GetSystemInterfacePhysicalResult, "GetSystemInterfacePhysicalResultWithNulls"
    ]
):
    """Parse 'get system interface physical'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> GetSystemInterfacePhysicalResult:
        """Read physical ports by hardware group and interface name."""
        rows = lines(output)
        result = GetSystemInterfacePhysicalResult(groups={})
        ports = None
        i = 0
        while i < len(rows):
            heading = rows[i]
            i += 1
            if group := re.fullmatch(r"== \[(.+)\]", heading):
                ports = {}
                insert(result["groups"], group[1], ports, heading)
            elif ports is not None:
                name = match_row(r"==\[(.+)\]", heading)[1]
                start = i
                while i < len(rows) and not rows[i].startswith("=="):
                    i += 1
                insert(ports, name, _port(rows[start:i]), heading)
            else:
                raise ValueError(f"Missing interface group before {heading}")
        if not result["groups"] or not all(result["groups"].values()):
            raise ValueError("Missing physical ports")
        return result
