"""Parse 'show mdns-sd cache remote' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._mdns_sd import ServiceName, cache_rows
from muninn.parsers.iosxe._multicast import CELL, counter_pair, unset
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mdns_sd_cache_remote import (
        ShowMdnsSdCacheRemoteResultWithNulls,
    )


class RemoteService(TypedDict):
    """Lifetime, location, and role of the remote service."""

    ttl: NotRequired[int]
    remaining: NotRequired[int]
    location_id: NotRequired[str]
    user_role: NotRequired[str]


class ShowMdnsSdCacheRemoteResult(TypedDict):
    """Remote services by name and VLAN."""

    services: dict[ServiceName, dict[VlanId, RemoteService]]


_HEADER = "Service Name TTL Vlan ID Location ID User Role"
_ROW = re.compile(
    rf"(.+?)\s+({NUMBER}/{NUMBER}|{MISSING})\s+(\d+)\s+({CELL})(?:\s+(.+))?"
)


@register(OS.CISCO_IOSXE, "show mdns-sd cache remote")
class ShowMdnsSdCacheRemoteParser(
    BaseParser[ShowMdnsSdCacheRemoteResult, "ShowMdnsSdCacheRemoteResultWithNulls"]
):
    """Read remote mDNS services."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowMdnsSdCacheRemoteResult:
        """Split the TTL column into total and remaining time."""
        result = ShowMdnsSdCacheRemoteResult(services={})
        for line in cache_rows(output, _HEADER, gaps=(25, 37, 48, 65)):
            row = _ROW.fullmatch(line)
            if not row:
                raise ValueError(f"Invalid remote mDNS service: {line}")
            name, lifetime, vlan, location, role = row.groups("")
            entry = RemoteService()
            ttl, remaining = counter_pair(lifetime, line)
            if ttl is not None:
                entry["ttl"] = ttl
            if remaining is not None:
                entry["remaining"] = remaining
            if not unset(location):
                entry["location_id"] = location
            if not unset(role):
                entry["user_role"] = role
            add(result["services"].setdefault(name, {}), vlan, entry, line)
        return result
