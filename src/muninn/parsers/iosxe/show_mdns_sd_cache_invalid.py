"""Parse 'show mdns-sd cache invalid' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._mdns_sd import MacAddress, ServiceName, cache_rows
from muninn.parsers.iosxe._multicast import CELL, unset
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mdns_sd_cache_invalid import (
        ShowMdnsSdCacheInvalidResultWithNulls,
    )


class RecordFlags(TypedDict, total=False):
    """Resource record flags for an invalid service."""

    ptr: bool
    srv: bool
    a_aaaa: bool
    txt: bool


class ShowMdnsSdCacheInvalidResult(TypedDict):
    """Invalid services by name and MAC address."""

    services: dict[ServiceName, dict[MacAddress, RecordFlags]]


_HEADER = "[<SERVICE NAME>] [Mac Address] [<PTR>] [<SRV>] [<A/AAAA>] [<TXT>]"
_ROW = re.compile(rf"(.+?)\s+({MAC_ADDRESS})" + rf"\s+({CELL})" * 4)


@register(OS.CISCO_IOSXE, "show mdns-sd cache invalid")
class ShowMdnsSdCacheInvalidParser(
    BaseParser[ShowMdnsSdCacheInvalidResult, "ShowMdnsSdCacheInvalidResultWithNulls"]
):
    """Read invalid mDNS service entries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowMdnsSdCacheInvalidResult:
        """Translate the four Y/N columns to boolean flags."""
        result = ShowMdnsSdCacheInvalidResult(services={})
        for line in cache_rows(
            output, _HEADER, title="Invalid mDNS services", gaps=(51, 68, 76, 84, 95)
        ):
            row = _ROW.fullmatch(line)
            if not row:
                raise ValueError(f"Invalid mDNS service: {line}")
            flags = RecordFlags()
            for key, value in zip(
                ("ptr", "srv", "a_aaaa", "txt"), row.groups()[2:], strict=True
            ):
                if unset(value):
                    continue
                if value not in {"Y", "N"}:
                    raise ValueError(f"Invalid mDNS record flag: {line}")
                flags[key] = value == "Y"
            add(result["services"].setdefault(row[1], {}), row[2], flags, line)
        return result
