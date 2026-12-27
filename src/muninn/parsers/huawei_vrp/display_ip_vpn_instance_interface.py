"""Parse Huawei VRP 'display ip vpn-instance interface' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import (
    blocks,
    count,
    insert,
    lines,
    port_name,
)
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_ip_vpn_instance_interface import (
        DisplayIpVpnInstanceInterfaceResultWithNulls,
    )


class Instance(TypedDict):
    """VPN instance ID and assigned interfaces."""

    id: str
    interface_number: NotRequired[int]
    interfaces: list[str]


class DisplayIpVpnInstanceInterfaceResult(TypedDict):
    """Interface membership by VPN instance name."""

    vpn_instances: dict[VrfName, Instance]
    total: NotRequired[int]


def _instance(identifier: str, data: list[str]) -> Instance:
    summary = re.fullmatch(r"Interface Number\s*:\s*(\S+)", data[0]) if data else None
    ports = re.fullmatch(r"Interface list\s*:\s*(.*)", " ".join(data[1:]))
    if summary and summary[1] == "0" and len(data) == 1:
        return Instance(id=identifier, interface_number=0, interfaces=[])
    if not summary or not ports:
        raise ValueError(f"Invalid interface list: {data}")
    entry = Instance(id=identifier, interfaces=[])
    if (number := count(summary[1], summary[0])) is not None:
        entry["interface_number"] = number
    if populated(ports[1]):
        for item in ports[1].split(","):
            name = port_name(item.strip(), ports[0])
            if name in entry["interfaces"]:
                raise ValueError(f"Repeated interface: {name}")
            entry["interfaces"].append(name)
    return entry


@register(OS.HUAWEI_VRP, "display ip vpn-instance interface")
class DisplayIpVpnInstanceInterfaceParser(
    BaseParser[
        DisplayIpVpnInstanceInterfaceResult,
        "DisplayIpVpnInstanceInterfaceResultWithNulls",
    ]
):
    """Parse 'display ip vpn-instance interface'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VRF, ParserTag.VPN, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayIpVpnInstanceInterfaceResult:
        """Parse the output of 'display ip vpn-instance interface'."""
        rows = lines(output)
        total = re.fullmatch(r"Total VPN-Instances configured\s*:\s*(\S+)", rows[0])
        if not total:
            raise ValueError(f"Invalid VPN total: {rows[0]}")
        result = DisplayIpVpnInstanceInterfaceResult(vpn_instances={})
        if (number := count(total[1], rows[0])) is not None:
            result["total"] = number
        header = re.compile(r"VPN-Instance Name and ID\s*:\s*(\S+),\s*(\d+)")
        for match, data in blocks(rows[1:], header):
            insert(
                result["vpn_instances"], match[1], _instance(match[2], data), match[0]
            )
        return result
