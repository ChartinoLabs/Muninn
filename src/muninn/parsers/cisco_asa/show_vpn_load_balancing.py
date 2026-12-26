"""Parse Cisco ASA ``show vpn load-balancing``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines, counters
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.parsers.iosxe._fields import CELL, sparse_row
from muninn.patterns import IPV4_ADDRESS, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_vpn_load_balancing import (
        ShowVpnLoadBalancingResultWithNulls,
    )


class LicenseLoad(TypedDict, total=False):
    """License use for one peer and license category."""

    limit: int
    used: int
    load_pct: int


class Peer(TypedDict, total=False):
    """Peer properties and license usage joined on public IP."""

    role: str
    priority: int
    model: str
    load_balancing_version: str
    starred: bool
    anyconnect_premium_essentials: LicenseLoad
    other_vpn: LicenseLoad


class ShowVpnLoadBalancingResult(TypedDict, total=False):
    """Cluster state and peers."""

    status: str
    role: str
    failover: str
    encryption: str
    peer_count: int
    cluster_ip: str
    peers: dict[Annotated[str, SchemaDoc("Peer public IP address.")], Peer]


_HEADINGS = {
    "Status Role Failover Encryption Peers Cluster IP",
    "Role Pri Model Load-Balancing Version Public IP",
    "AnyConnect Premium/Essentials Other VPN Public IP",
    "Limit Used Load Limit Used Load",
}
_SUMMARY = re.compile(
    rf"({CELL})\s+({CELL})\s+({CELL})\s+({CELL})\s+({NUMBER})\s+(\S+)"
)
_PEER = re.compile(
    rf"({CELL})\s+({NUMBER})\s+({CELL})\s+({CELL})\s+({IPV4_ADDRESS})(\*)?"
)
_LOAD = re.compile(
    (rf"({NUMBER})\s+({NUMBER})\s+({NUMBER})%?\s+") * 2 + rf"({IPV4_ADDRESS})(\*)?"
)


def _aligned(line: str, gaps: tuple[int, ...]) -> str:
    # All three tables permit an empty first field.
    if not line[: gaps[0]].strip():
        line = "-" + line[1:]
    return sparse_row(line, gaps).strip()


def _cluster(line: str) -> re.Match[str] | None:
    if len(line.split()) < 3:
        return None
    return _SUMMARY.fullmatch(_aligned(line, (10, 19, 30, 43, 53)))


def _peer(
    result: ShowVpnLoadBalancingResult,
    line: str,
    seen: set[tuple[bool, str]],
    *,
    load: bool,
) -> None:
    row = line.strip()
    if load:
        # The two load rows have different padding. Work back from Public IP.
        ip_start = line.rfind(" ") + 1
        if ip_start >= 49:
            row = _aligned(line, tuple(ip_start - i for i in (42, 35, 24, 12, 5, 1)))
    else:
        row = _aligned(line, (7, 12, 30, 54))
    if not (m := (_LOAD if load else _PEER).fullmatch(row)):
        raise ValueError(f"Invalid VPN peer: {line}")
    *values, ip, star = m.groups()
    if (load, ip) in seen:
        raise ValueError(f"Duplicate VPN peer: {line}")
    seen.add((load, ip))
    peer = result.setdefault("peers", {}).setdefault(ip, Peer())
    if star:
        peer["starred"] = True
    if load:
        keys = ("limit", "used", "load_pct")
        peer["anyconnect_premium_essentials"] = cast(
            LicenseLoad, counters(keys, *values[:3])
        )
        peer["other_vpn"] = cast(LicenseLoad, counters(keys, *values[3:]))
    else:
        keys = ("role", "priority", "model", "load_balancing_version")
        for key, value in zip(keys, values, strict=True):
            if not is_unset(value):
                cast(dict, peer)[key] = int(value) if key == "priority" else value


@register(OS.CISCO_ASA, "show vpn load-balancing")
class ShowVpnLoadBalancingParser(
    BaseParser[ShowVpnLoadBalancingResult, "ShowVpnLoadBalancingResultWithNulls"]
):
    """Parser for Cisco ASA ``show vpn load-balancing``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VPN, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVpnLoadBalancingResult:
        """Parse ``show vpn load-balancing`` CLI output."""
        result = ShowVpnLoadBalancingResult()
        seen: set[tuple[bool, str]] = set()
        section = ""
        for raw in cli_lines(output, aligned=True):
            line = raw.strip()
            if (
                SEPARATOR_DASH_RE.fullmatch(line)
                or " ".join(line.split()) in _HEADINGS
                or re.fullmatch(r"-+\s+-+", line)
            ):
                continue
            if line in {"Peers:", "Total License Load:"}:
                section = line
            elif section:
                _peer(result, raw, seen, load=section == "Total License Load:")
            elif not result and (m := _cluster(raw)):
                keys = (
                    "status",
                    "role",
                    "failover",
                    "encryption",
                    "peer_count",
                    "cluster_ip",
                )
                for key, value in zip(keys, m.groups(), strict=True):
                    if not is_unset(value):
                        cast(dict, result)[key] = (
                            int(value) if key == "peer_count" else value
                        )
            else:
                raise ValueError(f"Invalid VPN cluster row: {line}")
        if not result:
            raise ValueError("Missing cluster data")
        return result
