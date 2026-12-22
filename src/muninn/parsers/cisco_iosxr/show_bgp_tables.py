"""IOS XR VPLS, VPN and VRF IPv4 BGP tables, grouped by RD, prefix and next hop."""

import re
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, TypeVar

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr.show_bgp_l2vpn_evpn import split_rd_sections
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_tables import (
        UnicastResultWithNulls,
        VplsResultWithNulls,
        VpnResultWithNulls,
    )

VplsNetwork = Annotated[
    str, SchemaDoc("VPLS network from the Network column, such as `1:1/32`.")
]
NextHopAddress = Annotated[str, SchemaDoc("Next-hop address.")]
PathNumber = Annotated[
    str, SchemaDoc("Path number within the next hop, starting at 1.")
]
RouteDistinguisher = Annotated[str, SchemaDoc("BGP route distinguisher.")]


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
    routes: dict[VplsNetwork, dict[NextHopAddress, dict[PathNumber, VplsPath]]]


class VplsResult(TypedDict):
    """VPLS routes by route distinguisher."""

    route_distinguishers: dict[RouteDistinguisher, VplsSection]


class VpnSection(TypedDict):
    """VPNv4 or VPNv6 routes by network, next hop and occurrence."""

    default_vrf: NotRequired[str]
    routes: dict[Prefix, dict[NextHopAddress, dict[PathNumber, UnicastPath]]]


class VpnResult(TypedDict):
    """VPNv4 or VPNv6 routes by route distinguisher."""

    route_distinguishers: dict[RouteDistinguisher, VpnSection]


class UnicastResult(TypedDict):
    """Single VRF routes by network, next hop and occurrence."""

    routes: dict[Prefix, dict[NextHopAddress, dict[PathNumber, UnicastPath]]]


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
    wrapped_status = ""
    for line in lines:
        if (
            not line.strip()
            or line.strip().startswith("Processed ")
            or line.endswith("#")
        ):
            continue
        if len(line[3:].split()) == 1 and not line[:3].isspace():
            # A network too long for its column is printed alone; its path follows.
            network, wrapped_status = line[3:].strip(), line[:3]
            continue
        if wrapped_status and not line[:3].strip():
            line = wrapped_status + line[3:]
        wrapped_status = ""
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
class ShowBgpL2vpnVplsParser(BaseParser["VplsResult", "VplsResultWithNulls"]):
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


@register(OS.CISCO_IOSXR, "show bgp vpnv4 unicast")
@register(OS.CISCO_IOSXR, "show bgp vpnv6 unicast")
@register(OS.CISCO_IOSXR, "show bgp instance all vrf default vpnv4 unicast")
class ShowBgpVpnUnicastParser(BaseParser["VpnResult", "VpnResultWithNulls"]):
    """Parse VPNv4 or VPNv6 unicast routes in every route distinguisher.

    Each RD block keeps the VRF it is the default for, when the header names one.
    Also registered for 'show bgp instance all vrf default vpnv4 unicast', which
    prints one instance banner before the same table.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.BGP, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> VpnResult:
        """Parse all VPN route distinguisher blocks."""
        _, sections = split_rd_sections(output.splitlines())
        result: VpnResult = {"route_distinguishers": {}}
        for rd, vrf, _, lines in sections:
            if rd in result["route_distinguishers"]:
                msg = "Duplicate VPN route distinguisher"
                raise ValueError(msg)
            entry: VpnSection = {"routes": _routes(lines, _unicast)}
            if vrf:
                entry["default_vrf"] = vrf
            result["route_distinguishers"][rd] = entry
        if not sections:
            msg = "No VPN route distinguishers"
            raise ValueError(msg)
        return result


@register(
    OS.CISCO_IOSXR,
    r"show bgp vpnv4 unicast vrf (?P<vrf>\S+)",
    doc_template="show bgp vpnv4 unicast vrf <vrf>",
)
@register(
    OS.CISCO_IOSXR,
    r"show bgp vrf (?P<vrf>(?!all )\S+) ipv4 unicast",
    doc_template="show bgp vrf <vrf> ipv4 unicast",
)
class ShowBgpVrfIpv4UnicastParser(
    BaseParser["UnicastResult", "UnicastResultWithNulls"]
):
    """Parse IPv4 unicast routes in one named VRF.

    Also registered for 'show bgp vpnv4 unicast vrf <vrf>', which prints the
    VRF's routes in the same single Route Distinguisher block.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.BGP, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> UnicastResult:
        """Parse one VRF's RD block."""
        _, sections = split_rd_sections(output.splitlines())
        ((_, _, _, lines),) = sections
        return {"routes": _routes(lines, _unicast)}


_COLUMNS = re.compile(r"^\s*Network\s+Next Hop\s+Metric\s+LocPrf\s+Weight\s+Path\s*$")


@register(OS.CISCO_IOSXR, "show bgp instance all vrf default ipv4 unicast")
class ShowBgpInstanceAllVrfDefaultIpv4UnicastParser(
    BaseParser["UnicastResult", "UnicastResultWithNulls"]
):
    """Parse IPv4 unicast routes of the default VRF in every BGP instance.

    The default VRF's table has no Route Distinguisher block: its routes
    follow the column header directly. They are returned in the same shape
    as for 'show bgp vrf <vrf> ipv4 unicast'.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> UnicastResult:
        """Parse the routes after the column header."""
        lines = output.splitlines()
        start = next((i for i, line in enumerate(lines) if _COLUMNS.match(line)), None)
        if start is None:
            msg = "No BGP route table found in output"
            raise ValueError(msg)
        return {"routes": _routes(lines[start + 1 :], _unicast)}
