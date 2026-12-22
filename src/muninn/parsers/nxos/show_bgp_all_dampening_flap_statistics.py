"""Parser for 'show bgp all dampening flap-statistics' command on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_bgp_all_dampening_flap_statistics import (
        ShowBgpAllDampeningFlapStatisticsResultWithNulls,
    )

RouteDistinguisher = Annotated[str, SchemaDoc("BGP route distinguisher.")]
Network = Annotated[str, SchemaDoc("Network prefix or EVPN or Link-State NLRI.")]


class FlapEntry(TypedDict):
    """A path to a network, including rows with only statistics."""

    status: NotRequired[str]
    best: NotRequired[bool]
    path_type: NotRequired[str]
    peer: NotRequired[str]
    flaps: int
    duration: str
    reuse_time: NotRequired[str]
    current_penalty: int
    suppress_limit: int
    reuse_limit: int


class FlapTable(TypedDict):
    """Statistics for one address family or route distinguisher."""

    dampening_enabled: NotRequired[bool]
    history_paths: NotRequired[int]
    dampened_paths: NotRequired[int]
    networks: NotRequired[dict[Network, list[FlapEntry]]]


class AddressFamilyEntry(FlapTable):
    """A family with a direct table or tables by route distinguisher."""

    route_distinguishers: NotRequired[dict[RouteDistinguisher, FlapTable]]


class VrfEntry(TypedDict):
    """Schema for a single VRF."""

    address_families: dict[AddressFamily, AddressFamilyEntry]


class ShowBgpAllDampeningFlapStatisticsResult(TypedDict):
    """Schema for 'show bgp all dampening flap-statistics' parsed output."""

    vrfs: dict[VrfName, VrfEntry]


_HEADER = re.compile(r"^Flap Statistics for VRF (\S+),\s+address family (.+):$")
_SUMMARY = re.compile(
    r"^Dampening (configured|not configured), (\d+) history paths, "
    r"(\d+) dampened paths$"
)
_RD = re.compile(r"^Route Distinguisher:\s+(\S+)$")
_COLUMNS = re.compile(r"^Network\s+Peer\s+Flaps\s+Duration\s+ReuseTime")
_ROW = re.compile(
    r"^(?:(?P<status>[dsxh*])(?P<best>[ >])(?P<type>[ei])\s+"
    r"(?P<network>\S+)\s+(?P<peer>\S+)\s+)?"
    r"(?P<flaps>\d+)\s+(?P<duration>\S+)\s+(?:(?P<reuse>\S+)\s+)?"
    r"(?P<penalty>\d+)/(?P<suppress>\d+)/(?P<limit>\d+)$"
)
_STATUS_MAP = {
    "d": "dampened",
    "s": "suppressed",
    "x": "deleted",
    "h": "history",
    "*": "valid",
}


def _add_row(
    table: FlapTable, paths: list[FlapEntry] | None, match: re.Match[str]
) -> list[FlapEntry]:
    """Append a path and retain its network's list for continuation rows."""
    entry: FlapEntry = {
        "flaps": int(match["flaps"]),
        "duration": match["duration"],
        "current_penalty": int(match["penalty"]),
        "suppress_limit": int(match["suppress"]),
        "reuse_limit": int(match["limit"]),
    }
    if match["reuse"]:
        entry["reuse_time"] = match["reuse"]
    if network := match["network"]:
        paths = table.setdefault("networks", {}).setdefault(network, [])
        entry["status"] = _STATUS_MAP[match["status"]]
        entry["best"] = match["best"] == ">"
        entry["path_type"] = "external" if match["type"] == "e" else "internal"
        entry["peer"] = match["peer"]
    elif paths is None:
        msg = "Flap statistics row before any network in this table"
        raise ValueError(msg)

    paths.append(entry)
    return paths


@register(OS.CISCO_NXOS, "show bgp all dampening flap-statistics")
class ShowBgpAllDampeningFlapStatisticsParser(
    BaseParser[
        "ShowBgpAllDampeningFlapStatisticsResult",
        "ShowBgpAllDampeningFlapStatisticsResultWithNulls",
    ],
):
    """Parser for 'show bgp all dampening flap-statistics' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpAllDampeningFlapStatisticsResult:
        """Parse each heading and its table, including explicitly empty tables."""
        vrfs: dict[str, VrfEntry] = {}
        family: AddressFamilyEntry | None = None
        table: FlapTable | None = None
        paths: list[FlapEntry] | None = None
        summary = None
        for raw in output.splitlines():
            line = raw.strip()
            if header := _HEADER.match(line):
                vrf = vrfs.setdefault(header[1], {"address_families": {}})
                family = vrf["address_families"].setdefault(header[2], {})
                table = family
                paths = None
                summary = None
            elif family is not None and (dist := _RD.match(line)):
                rd = dist[1]
                table = family.setdefault("route_distinguishers", {}).setdefault(rd, {})
                paths = None
            elif match := _SUMMARY.match(line):
                # The summary precedes the optional route distinguisher.
                summary = match
            elif table is not None and _COLUMNS.match(line):
                table.setdefault("networks", {})
                paths = None
                if summary:
                    table["dampening_enabled"] = summary[1] == "configured"
                    table["history_paths"] = int(summary[2])
                    table["dampened_paths"] = int(summary[3])
            elif table is not None and (row := _ROW.match(line)):
                paths = _add_row(table, paths, row)

        if not vrfs:
            msg = "No BGP dampening flap-statistics entries found in output"
            raise ValueError(msg)

        return {"vrfs": vrfs}
