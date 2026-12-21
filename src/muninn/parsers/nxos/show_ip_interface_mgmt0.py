"""Parse the IPv4 management interface on ACI switches."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_interface_mgmt0 import (
        ShowIpInterfaceMgmtResultWithNulls,
    )


class ShowIpInterfaceMgmtResult(TypedDict):
    """IPv4 status and policy for the single management interface."""

    vrf: NotRequired[str]
    protocol_status: str
    link_status: str
    admin_status: str
    ip_mtu: NotRequired[int]
    proxy_arp: NotRequired[bool]
    local_proxy_arp: NotRequired[bool]
    multicast_routing: NotRequired[bool]
    icmp_redirects: NotRequired[bool]
    directed_broadcast: NotRequired[bool]
    forwarding: NotRequired[bool]
    icmp_unreachables: NotRequired[bool]
    icmp_port_unreachable: NotRequired[bool]


_FLAGS = {
    "ip proxy arp": "proxy_arp",
    "ip local proxy arp": "local_proxy_arp",
    "ip multicast routing": "multicast_routing",
    "ip icmp redirects": "icmp_redirects",
    "ip directed-broadcast": "directed_broadcast",
    "ip forwarding": "forwarding",
    "ip icmp unreachables (except port)": "icmp_unreachables",
    "ip icmp port-unreachable": "icmp_port_unreachable",
}
_STATUS = re.compile(
    r"^mgmt0,\s+Interface status:\s+protocol-(?P<protocol_status>\w+)/"
    r"link-(?P<link_status>\w+)/admin-(?P<admin_status>\w+)",
    re.I,
)


def _parse_policy(line: str, result: dict[str, object]) -> None:
    """Retain only explicit IPv4 policy settings and the IP MTU."""
    if match := re.match(r"IP MTU:\s+(\d+) bytes", line):
        result["ip_mtu"] = int(match[1])
        return
    label, _, value = line.lower().partition(":")
    key = _FLAGS.get(label.strip())
    if key and value.strip() in ("enabled", "disabled"):
        result[key] = value.strip() == "enabled"


@register(OS.CISCO_ACI, "show ip interface mgmt0")
class ShowIpInterfaceMgmtParser(
    BaseParser[ShowIpInterfaceMgmtResult, "ShowIpInterfaceMgmtResultWithNulls"]
):
    """Read mgmt0 policy without collecting addresses, handles or statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowIpInterfaceMgmtResult:
        """Parse only the requested management interface block."""
        vrf: str | None = None
        result: dict[str, object] = {}
        for raw in output.splitlines():
            line = raw.strip()
            if match := re.match(r'IP Interface Status for VRF "([^"]+)"', line):
                if result:
                    break
                vrf = match[1]
            elif match := _STATUS.match(line):
                result.update(match.groupdict())
                if vrf:
                    result["vrf"] = vrf
            elif not result:
                continue
            elif ", Interface status:" in line:
                break
            else:
                _parse_policy(line, result)
        if "protocol_status" not in result:
            raise ValueError("Missing mgmt0 interface status")
        return cast(ShowIpInterfaceMgmtResult, result)
