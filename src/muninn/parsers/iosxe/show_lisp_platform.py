"""Parse IOS-XE show lisp platform output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fields import add, counter_value, is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_platform import (
        ShowLispPlatformResultWithNulls,
    )

Layer = Annotated[str, SchemaDoc("Platform forwarding layer, such as L2 or L3.")]


class RlocSupport(TypedDict, total=False):
    """Local and remote forwarding support."""

    local: str
    remote: str


class EidCounters(TypedDict, total=False):
    """Reported mapping counts and cache status for an address family."""

    multiplier: int
    local_eid_counter: int
    remote_eid_counter: int
    remote_eid_idle_counter: int
    mapping_cache_full: str


class PlatformLimit(TypedDict):
    """Forwarding limit, utilization, and related EID counters."""

    limit: NotRequired[int]
    total_current_utilization_percent: NotRequired[int]
    address_families: dict[AddressFamily, EidCounters]


class ShowLispPlatformResult(TypedDict):
    """LISP forwarding capabilities, platform limits, and configuration styles."""

    parallel_lisp_instance_limit: NotRequired[int]
    rloc_forwarding_support: dict[AddressFamily, RlocSupport]
    signal_forward_support: NotRequired[dict[AddressFamily, str]]
    platform_reported_limits: NotRequired[dict[Layer, PlatformLimit]]
    software_only_counters: NotRequired[dict[AddressFamily, EidCounters]]
    latest_supported_config_style: NotRequired[str]
    current_config_style: NotRequired[str]


def _unique_rows(lines: Lines, pattern: str) -> Iterator[re.Match[str]]:
    """Check the whole label for duplicates before dropping placeholders."""
    seen: set[str] = set()
    while row := lines.take(pattern):
        label = row[0].partition(":")[0]
        if label in seen:
            raise ValueError(f"Duplicate platform field: {row[0]}")
        seen.add(label)
        yield row
    if not seen:
        raise ValueError(f"Missing platform fields: {lines.next_line}")


def _rlocs(lines: Lines) -> dict[str, RlocSupport]:
    lines.expect("RLOC forwarding support:")
    rows: dict[str, RlocSupport] = {}
    for row in _unique_rows(lines, r"(\S+) RLOC, (local|remote):\s+(.+)"):
        support = rows.setdefault(row[1], RlocSupport())
        if not is_placeholder(row[3]):
            cast(dict[str, str], support)[row[2]] = row[3]
    return rows


def _counters(lines: Lines) -> dict[str, EidCounters]:
    counters: dict[str, EidCounters] = {}
    pattern = (
        r"(\S+) (multiplier|local EID counter|remote EID counter|"
        r"remote EID idle counter|mapping cache full):\s+(.+)"
    )
    for row in _unique_rows(lines, pattern):
        entry = counters.setdefault(row[1], EidCounters())
        key = row[2].lower().replace(" ", "_")
        if not is_placeholder(row[3]):
            value = (
                row[3] if key == "mapping_cache_full" else counter_value(row[3], row[0])
            )
            cast(dict[str, object], entry)[key] = value
    return counters


def _limits(lines: Lines) -> dict[str, PlatformLimit]:
    limits: dict[str, PlatformLimit] = {}
    while row := lines.take(rf"(L\d+) limit:\s+({NUMBER})"):
        utilization = lines.take(
            rf"Total Current utilization:\s+(?:(\d+)%|{PLACEHOLDER}%?)"
        )
        entry = PlatformLimit(address_families=_counters(lines))
        if row[2].isdecimal():
            entry["limit"] = int(row[2])
        if utilization and utilization[1]:
            entry["total_current_utilization_percent"] = int(utilization[1])
        add(limits, row[1], entry, row[0])
    if not limits:
        raise ValueError(f"Missing limits: {lines.next_line}")
    return limits


@register(OS.CISCO_IOSXE, "show lisp platform")
class ShowLispPlatformParser(
    BaseParser[ShowLispPlatformResult, "ShowLispPlatformResultWithNulls"]
):
    """Parse show lisp platform."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispPlatformResult:
        """Read the optional capability and capacity sections independently."""
        lines = Lines(output, "show lisp platform")
        limit = lines.expect(rf"Parallel LISP instance limit:\s+({NUMBER})")
        result = ShowLispPlatformResult(rloc_forwarding_support=_rlocs(lines))
        if limit[1].isdecimal():
            result["parallel_lisp_instance_limit"] = int(limit[1])
        if lines.take(r"Support for signal\+forward:"):
            support = {
                row[1]: row[2]
                for row in _unique_rows(lines, r"(\S+):\s+(.+)")
                if not is_placeholder(row[2])
            }
            if support:
                result["signal_forward_support"] = support
        if lines.take("Platform reported limits:"):
            result["platform_reported_limits"] = _limits(lines)
        if lines.take("Software-only counters:"):
            result["software_only_counters"] = _counters(lines)
        if latest := lines.value(r"Latest supported config style:\s+(.+)"):
            result["latest_supported_config_style"] = latest
        if current := lines.value(r"Current config style:\s+(.+)"):
            result["current_config_style"] = current
        lines.finish()
        return result
