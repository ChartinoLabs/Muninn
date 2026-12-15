"""IOS XR VPLS and VRF IPv4 BGP tables, grouped by RD, prefix and next hop."""

from collections.abc import Callable, Mapping
from typing import ClassVar, NotRequired, TypedDict, TypeVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr.show_bgp_l2vpn_evpn import split_rd_sections
from muninn.registry import register
from muninn.tags import ParserTag


class VplsPath(TypedDict):
    """Path flags and the two label columns."""

    status_codes: str
    received_label: str
    local_label: str


class UnicastPath(TypedDict):
    """Path attributes from the Metric through Path columns."""

    status_codes: str
    metric: NotRequired[int]
    local_preference: NotRequired[int]
    weight: int
    as_path: NotRequired[str]
    origin: str


class VplsSection(TypedDict):
    """VPLS routes by network, next hop and occurrence."""

    default_vrf: NotRequired[str]
    routes: dict[str, dict[str, dict[str, VplsPath]]]


class VplsResult(TypedDict):
    """VPLS routes by route distinguisher."""

    route_distinguishers: dict[str, VplsSection]


class UnicastResult(TypedDict):
    """Single VRF routes by network, next hop and occurrence."""

    routes: dict[str, dict[str, dict[str, UnicastPath]]]


def _unicast(line: str) -> UnicastPath:
    """Read the right-aligned MED and local preference independently."""
    weight, *path, origin = line[55:].split()
    result: UnicastPath = {
        "status_codes": line[:3].strip(),
        "weight": int(weight),
        "origin": origin,
    }
    if metric := line[38:48].strip():
        result["metric"] = int(metric)
    if preference := line[48:55].strip():
        result["local_preference"] = int(preference)
    if path:
        result["as_path"] = " ".join(path)
    return result


def _vpls(line: str) -> VplsPath:
    """Keep literal label states such as nolabel."""
    received, local = line[38:].split()
    return {
        "status_codes": line[:3].strip(),
        "received_label": received,
        "local_label": local,
    }


T = TypeVar("T", bound=Mapping[str, object])


def _routes(
    lines: list[str], parse_path: Callable[[str], T]
) -> dict[str, dict[str, dict[str, T]]]:
    """Retain repeated next hops, including indistinguishable reflected paths."""
    groups: dict[str, dict[str, list[T]]] = {}
    network = ""
    for line in lines:
        if (
            not line.strip()
            or line.strip().startswith("Processed ")
            or line.endswith("#")
        ):
            continue
        network = line[3:22].strip() or network
        hop = line[22:38].strip()
        if not network or not hop:
            msg = "Missing network or next hop in BGP path"
            raise ValueError(msg)
        groups.setdefault(network, {}).setdefault(hop, []).append(parse_path(line))

    # Number within a single next hop, independent of display order or MPLS labels.
    return {
        prefix: {
            hop: {str(i): row for i, row in enumerate(sorted(rows, key=_path_order), 1)}
            for hop, rows in hops.items()
        }
        for prefix, hops in groups.items()
    }


def _path_order(row: Mapping[str, object]) -> tuple[str, ...]:
    """Exclude router-assigned labels from path ordering."""
    return tuple(
        str(row.get(field, ""))
        for field in (
            "as_path",
            "origin",
            "metric",
            "local_preference",
            "weight",
            "status_codes",
        )
    )


@register(OS.CISCO_IOSXR, "show bgp l2vpn vpls")
class ShowBgpL2vpnVplsParser(BaseParser["VplsResult"]):
    """Parse the label view, including imported routes under the local RD."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> VplsResult:
        """Parse all VPLS route distinguisher blocks."""
        _, sections = split_rd_sections(output.splitlines())
        result: VplsResult = {"route_distinguishers": {}}
        for rd, vrf, _, lines in sections:
            if rd in result["route_distinguishers"]:
                msg = "Duplicate VPLS route distinguisher"
                raise ValueError(msg)
            entry: VplsSection = {"routes": _routes(lines, _vpls)}
            if vrf:
                entry["default_vrf"] = vrf
            result["route_distinguishers"][rd] = entry
        if not sections:
            msg = "No VPLS route distinguishers"
            raise ValueError(msg)
        return result


@register(
    OS.CISCO_IOSXR,
    r"show bgp vrf (?P<vrf>(?!all )\S+) ipv4 unicast",
    doc_template="show bgp vrf <vrf> ipv4 unicast",
)
class ShowBgpVrfIpv4UnicastParser(BaseParser["UnicastResult"]):
    """Parse IPv4 unicast routes in one named VRF."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.BGP, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> UnicastResult:
        """Parse one VRF's RD block."""
        _, sections = split_rd_sections(output.splitlines())
        ((_, _, _, lines),) = sections
        return {"routes": _routes(lines, _unicast)}
