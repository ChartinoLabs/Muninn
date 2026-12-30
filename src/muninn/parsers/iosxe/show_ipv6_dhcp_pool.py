"""Parse IOS-XE show ipv6 dhcp pool output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._dhcp import (
    IPV6,
    VALUE,
    blocks,
    check_new,
    cli_lines,
    count,
    lifetime,
    missing,
)
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_dhcp_pool import ShowIpv6DhcpPoolResultWithNulls

PoolName = Annotated[str, SchemaDoc("DHCPv6 pool name.")]


class AllocationPrefix(TypedDict):
    """Address allocation lifetimes and usage."""

    valid_lifetime: NotRequired[int | str]
    preferred_lifetime: NotRequired[int | str]
    in_use: NotRequired[int]
    conflicts: NotRequired[int]


class Pool(TypedDict):
    """DHCPv6 pool configuration and client count."""

    address_allocation_prefixes: NotRequired[dict[Prefix, AllocationPrefix]]
    dns_servers: NotRequired[list[str]]
    domain_names: NotRequired[list[str]]
    active_clients: NotRequired[int]


ShowIpv6DhcpPoolResult = dict[PoolName, Pool]

_POOL = re.compile(r"DHCPv6 pool:\s*(\S+)")
_ALLOCATION = re.compile(
    rf"Address allocation prefix:\s+({IPV6}/\d+)\s+valid ({VALUE}) preferred ({VALUE})"
    rf"\s+\(({VALUE}) in use, ({VALUE}) conflicts\)"
)


def _prefix(match: re.Match[str]) -> AllocationPrefix:
    prefix = AllocationPrefix()
    if (in_use := count(match[4], match[0])) is not None:
        prefix["in_use"] = in_use
    if (conflicts := count(match[5], match[0])) is not None:
        prefix["conflicts"] = conflicts
    if not missing(match[2]):
        prefix["valid_lifetime"] = lifetime(match[2])
    if not missing(match[3]):
        prefix["preferred_lifetime"] = lifetime(match[3])
    return prefix


def _pool(lines: list[str]) -> Pool:
    pool = Pool()
    for line in lines:
        if match := _ALLOCATION.fullmatch(line):
            prefixes = pool.setdefault("address_allocation_prefixes", {})
            check_new(prefixes, match[1], line)
            prefixes[match[1]] = _prefix(match)
        elif match := re.fullmatch(rf"DNS server:\s*({IPV6})", line):
            servers = pool.setdefault("dns_servers", [])
            check_new(servers, match[1], line)
            servers.append(match[1])
        elif match := re.fullmatch(r"Domain name:\s*(\S*|(?i:not set))", line):
            if not missing(match[1]):
                domains = pool.setdefault("domain_names", [])
                check_new(domains, match[1], line)
                domains.append(match[1])
        elif match := re.fullmatch(r"Active clients:\s*(.*)", line):
            check_new(pool, "active_clients", line)
            if (number := count(match[1], line)) is not None:
                pool["active_clients"] = number
        else:
            raise ValueError(f"Invalid DHCPv6 pool row: {line}")
    return pool


@register(OS.CISCO_IOSXE, "show ipv6 dhcp pool")
class ShowIpv6DhcpPoolParser(
    BaseParser[ShowIpv6DhcpPoolResult, "ShowIpv6DhcpPoolResultWithNulls"]
):
    """Parse show ipv6 dhcp pool."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.DHCP})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6DhcpPoolResult:
        """Collect DHCPv6 pools by name."""
        pools: ShowIpv6DhcpPoolResult = {}
        for header, lines in blocks(cli_lines(output, cls.command), _POOL):
            check_new(pools, header[1], header[0])
            if not lines:
                raise ValueError(f"Missing pool data: {header[0]}")
            pools[header[1]] = _pool(lines)
        if not pools:
            raise ValueError("Missing DHCPv6 pools")
        return pools
