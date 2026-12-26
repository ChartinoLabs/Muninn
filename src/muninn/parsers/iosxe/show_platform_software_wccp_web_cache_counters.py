"""Parse IOS-XE 'show platform software wccp web-cache counters' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import CELL, add, counter_value
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_wccp_web_cache_counters import (
        ShowPlatformSoftwareWccpWebCacheCountersResultWithNulls,
    )


CacheEngineAddress = Annotated[str, SchemaDoc("Cache engine IP address.")]


class CacheEngine(TypedDict, total=False):
    """Object ID and redirected packets for a cache engine."""

    obj_id: int
    redirect_packets: int


class Counters(TypedDict, total=False):
    """Reported counts for the web-cache service group."""

    unassigned: int
    dropped_due_to_closed_service: int
    bypass: int
    bypass_failed: int
    denied: int
    redirect: int


class ShowPlatformSoftwareWccpWebCacheCountersResult(TypedDict):
    """Service group tuple, counters, and cache engines."""

    service_group: list[int]
    counters: Counters
    cache_engines: NotRequired[dict[CacheEngineAddress, CacheEngine]]


_COUNTERS = {
    "Unassigned": "unassigned",
    "Dropped due to closed service": "dropped_due_to_closed_service",
    "Bypass": "bypass",
    "Bypass failed": "bypass_failed",
    "Denied": "denied",
    "Redirect": "redirect",
}


def _counters(lines: Lines) -> Counters:
    values: dict[str, int] = {}
    seen: set[str] = set()
    while row := lines.take(r"(.+) count\s*=\s*(.+)"):
        key = _COUNTERS.get(row[1])
        if not key or key in seen:
            raise ValueError(f"Unknown or duplicate WCCP counter: {row[0]}")
        seen.add(key)
        if (value := counter_value(row[2], row[0])) is not None:
            values[key] = value
    if not seen:
        raise ValueError(f"Missing service group counters before: {lines.next_line}")
    return cast(Counters, values)


@register(OS.CISCO_IOSXE, "show platform software wccp web-cache counters")
class ShowPlatformSoftwareWccpWebCacheCountersParser(
    BaseParser[
        ShowPlatformSoftwareWccpWebCacheCountersResult,
        "ShowPlatformSoftwareWccpWebCacheCountersResultWithNulls",
    ]
):
    """Parse 'show platform software wccp web-cache counters' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareWccpWebCacheCountersResult:
        """Read counters followed by per-engine redirects."""
        lines = Lines(output, "show platform software wccp web-cache counters")
        heading = lines.expect(r"Service Group \((\d+),\s*(\d+),\s*(\d+)\) counters")
        result = ShowPlatformSoftwareWccpWebCacheCountersResult(
            service_group=[int(x) for x in heading.groups()], counters=_counters(lines)
        )
        while lines.rows:
            row = lines.expect(
                rf"CE\s*=\s*({IPV4_ADDRESS}),\s*obj_id\s*=\s*({CELL}),"
                rf"\s*Redirect Packets\s*=\s*({CELL})"
            )
            engine = CacheEngine()
            if (obj_id := counter_value(row[2], row[0])) is not None:
                engine["obj_id"] = obj_id
            if (packets := counter_value(row[3], row[0])) is not None:
                engine["redirect_packets"] = packets
            add(result.setdefault("cache_engines", {}), row[1], engine, row[0])
        return result
