"""Parse IOS-XE detailed SD-WAN service chain statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER as COUNT
from ._fields import add
from ._security import Lines, counters, has_value
from .show_platform_software_sdwan_service_chain_database import PairNumber, ServiceName
from .show_platform_software_sdwan_service_chain_database_summary import (
    ChainName,
    VrfId,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_sdwan_service_chain_stats_detail import (  # noqa: E501
        ShowPlatformSoftwareSdwanServiceChainStatsDetailResultWithNulls,
    )


Role = Annotated[str, SchemaDoc("HA role as printed, such as active or backup.")]


class Tracker(TypedDict, total=False):
    """Tracker statistics for one direction."""

    sent: int
    dropped: int
    rtt: int


class Traffic(TypedDict, total=False):
    """Transmit and receive counts, labeled Sent and Rcvd in summary rows."""

    tx: int
    rx: int


class RoleStats(Traffic):
    """Counts and optional tracker statistics for an HA role."""

    tx_tracker: NotRequired[Tracker]
    rx_tracker: NotRequired[Tracker]


class ServiceStats(Traffic):
    """Service totals and HA pairs grouped by family and role."""

    ha_pairs: NotRequired[dict[PairNumber, dict[AddressFamily, dict[Role, RoleStats]]]]


class ChainStats(TypedDict, total=False):
    """Chain properties and per-service counters."""

    label: int
    state: str
    track_object: int
    description: str
    services: dict[ServiceName, ServiceStats]


class ShowPlatformSoftwareSdwanServiceChainStatsDetailResult(TypedDict):
    """Service chain statistics by VRF and chain name."""

    vrfs: dict[VrfId, dict[ChainName, ChainStats]]


_SUMMARY = rf"Summary:\s*(\S+),\s*VRF:\s*(\d+),\s*Label:\s*({COUNT}),\s*Status:\s*(.+)"
_SENT = rf"\s+Sent:\s*({COUNT})\s+Rcvd:\s*({COUNT})"
_TX = rf"tx:\s*({COUNT})\s+rx:\s*({COUNT})"
_TRACKER = rf" tracker:\s*sent:\s*({COUNT})\s+dropped:\s*({COUNT})\s+rtt:\s*({COUNT})"


def _traffic(match: re.Match[str]) -> Traffic:
    tx, rx = match.groups()[-2:]
    return cast(Traffic, counters(match[0], tx=tx, rx=rx))


def _tracker(row: re.Match[str]) -> Tracker:
    return cast(Tracker, counters(row[0], sent=row[1], dropped=row[2], rtt=row[3]))


def _roles(lines: Lines, *, summary: bool) -> dict[str, RoleStats]:
    roles: dict[str, RoleStats] = {}
    pattern = r"(\S+)" + _SENT if summary else r"(?!\++$)(\S+)"
    while role := lines.take(pattern):
        counts = role if summary else lines.take(_TX)
        if not counts:
            raise ValueError(
                f"Missing counters for {role[0]} before: {lines.next_line}"
            )
        entry = RoleStats(**_traffic(counts))
        if tx := lines.take("tx" + _TRACKER):
            entry["tx_tracker"] = _tracker(tx)
        if rx := lines.take("rx" + _TRACKER):
            entry["rx_tracker"] = _tracker(rx)
        add(roles, role[1], entry, role[0])
    if not roles:
        raise ValueError(f"Missing HA role before: {lines.next_line}")
    return roles


def _service(lines: Lines, header: re.Match[str], *, summary: bool) -> ServiceStats:
    totals = header if summary else lines.take(_TX)
    service = ServiceStats(**_traffic(totals)) if totals else ServiceStats()
    pattern = r"HA Pair" if summary else "ha_pair"
    while pair := lines.take(pattern + r"\s+(\d+):\s*(.+)"):
        families = service.setdefault("ha_pairs", {}).setdefault(pair[1], {})
        add(families, pair[2], _roles(lines, summary=summary), pair[0])
    return service


def _properties(
    lines: Lines, header: re.Match[str], *, summary: bool
) -> tuple[str, ChainStats]:
    entry = ChainStats()
    if summary:
        vrf = header[2]
        if has_value(header[3]):
            entry["label"] = int(header[3])
        if has_value(header[4]):
            entry["state"] = header[4]
    else:
        vrf = lines.expect(r"vrf:\s*(\d+)")[1]
        if (label := lines.number(r"label:\s*(.+)")) is not None:
            entry["label"] = label
        if state := lines.value(r"state:\s*(.+)"):
            entry["state"] = state
        if (track := lines.number(r"track obj:\s*(.+)")) is not None:
            entry["track_object"] = track
        if description := lines.value(r"description:\s*(.*)"):
            entry["description"] = description
    return vrf, entry


@register(OS.CISCO_IOSXE, "show platform software sdwan service-chain stats detail")
class ShowPlatformSoftwareSdwanServiceChainStatsDetailParser(
    BaseParser[
        ShowPlatformSoftwareSdwanServiceChainStatsDetailResult,
        "ShowPlatformSoftwareSdwanServiceChainStatsDetailResultWithNulls",
    ]
):
    """Parse detailed SD-WAN service chain statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SDWAN}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareSdwanServiceChainStatsDetailResult:
        """Read detailed SD-WAN service chain statistics."""
        lines = Lines(output, cls.command)
        summary = bool(lines.take("-+"))
        if summary:
            lines.expect("SDWAN Service-chain stats")
            lines.expect("-+")
        result = ShowPlatformSoftwareSdwanServiceChainStatsDetailResult(vrfs={})
        service_header = r"Service:\s+(\S+)" + _SENT if summary else r"service:\s+(\S+)"
        while lines.rows:
            header = lines.expect(_SUMMARY if summary else r"Service Chain:\s+(\S+)")
            vrf, entry = _properties(lines, header, summary=summary)
            while service := lines.take(service_header):
                stats = _service(lines, service, summary=summary)
                add(entry.setdefault("services", {}), service[1], stats, service[0])
            add(result["vrfs"].setdefault(vrf, {}), header[1], entry, header[0])
            if not summary:
                lines.take(r"\+{3,}")
        if not result["vrfs"]:
            raise ValueError("Missing service chain statistics")
        return result
