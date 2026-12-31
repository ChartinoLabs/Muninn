"""Parse HP ProCurve 'show ip' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.hp_procurve._procurve_fields import (
    fields,
    insert,
    lines,
    split_at,
    table,
    yes_no,
)
from muninn.patterns import IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_procurve.show_ip import ShowIpResultWithNulls


VlanName = Annotated[str, SchemaDoc("VLAN name.")]


class VlanIp(TypedDict, total=False):
    """VLAN IP configuration and standard and local proxy ARP flags."""

    ip_config: Required[str]
    ip_address: str
    subnet_mask: str
    proxy_arp_std: bool
    proxy_arp_local: bool


class ShowIpResult(TypedDict, total=False):
    """IP service settings and VLAN addresses."""

    ip_routing: str
    default_gateway: str
    default_ttl: int
    arp_age: int
    domain_suffix: str
    dns_server: str
    vlans: Required[dict[VlanName, VlanIp]]


_LABELS = {
    "IP Routing": "ip_routing",
    "Default Gateway": "default_gateway",
    "Default TTL": "default_ttl",
    "Arp Age": "arp_age",
    "Domain Suffix": "domain_suffix",
    "DNS server": "dns_server",
}
_HEADER = "VLAN | IP Config IP Address Subnet Mask"


def _proxy_flags(flags: str) -> tuple[str, str]:
    # A pair can be compact or padded. A lone local flag starts after
    # the three positions reserved for the standard flag.
    if not populated(flags.strip()):
        return "", ""
    parts = flags.split()
    if len(parts) == 2:
        return parts[0], parts[1]
    if flags[:3].strip():
        return flags.strip(), ""
    return "", flags.strip()


def _vlan(row: str, cells: list[str], proxy_start: int) -> VlanIp:
    config, address, mask = cells[:3]
    if not populated(config):
        raise ValueError(f"Missing IP configuration: {row}")
    entry = VlanIp(ip_config=config)
    for value in (address, mask):
        if populated(value) and not IPV4_ADDRESS_RE.fullmatch(value):
            raise ValueError(f"Invalid address: {row}")
    if populated(address):
        entry["ip_address"] = address
    if populated(mask):
        entry["subnet_mask"] = mask
    if proxy_start >= 0:
        standard, local = _proxy_flags(row[proxy_start:])
        if populated(standard):
            entry["proxy_arp_std"] = yes_no(standard, row)
        if populated(local):
            entry["proxy_arp_local"] = yes_no(local, row)
    return entry


@register(OS.HP_PROCURVE, "show ip")
class ShowIpParser(BaseParser[ShowIpResult, "ShowIpResultWithNulls"]):
    """Parse 'show ip'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpResult:
        """Read the output of 'show ip'."""
        rows = lines(output, cls.command, "Internet (IP) Service")
        settings, data = split_at(rows, r"(?:VLAN\s+)?\|.*")
        result = cast(
            ShowIpResult, fields(settings, _LABELS, numbers=("default_ttl", "arp_age"))
        )
        result["vlans"] = {}
        proxy_start = data[0].find("Proxy ARP") if data else -1
        for row, cells in table(
            data, _HEADER, f"{_HEADER} Proxy ARP", f"| Proxy ARP {_HEADER} Std Local"
        ):
            insert(result["vlans"], cells[0], _vlan(row, cells[1:], proxy_start), row)
        return result
