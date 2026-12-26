"""Parser for 'show sdwan omp tlocs' on IOS-XE."""

from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

from ._sdwan import read_field, read_number, read_properties, read_row, read_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_omp_tlocs import ShowSdwanOmpTlocsResultWithNulls

TlocIp = Annotated[str, SchemaDoc("TLOC system IP address.")]
Color = Annotated[str, SchemaDoc("TLOC transport color.")]
Encapsulation = Annotated[str, SchemaDoc("TLOC encapsulation.")]
EndpointAddress = Annotated[str, SchemaDoc("Transport IP address.")]


class TlocAttributes(TypedDict):
    """TLOC attributes, with public and private ports keyed by address."""

    attribute_type: NotRequired[str]
    encap_key: NotRequired[str]
    encap_proto: NotRequired[int | str]
    encap_spi: NotRequired[int]
    encap_auth: NotRequired[list[str]]
    encap_encrypt: NotRequired[str]
    public_ports: NotRequired[dict[EndpointAddress, int]]
    private_ports: NotRequired[dict[EndpointAddress, int]]
    bfd_status: NotRequired[str]
    domain_id: NotRequired[int]
    site_id: NotRequired[int]
    overlay_id: NotRequired[int]
    preference: NotRequired[int]
    device_group: NotRequired[str]
    region_id: NotRequired[str]
    mrf_route_originator: NotRequired[str]
    affinity_group: NotRequired[str]
    tag: NotRequired[str]
    stale: NotRequired[str]
    weight: NotRequired[int]
    version: NotRequired[int]
    gen_id: NotRequired[str]
    carrier: NotRequired[str]
    restrict: NotRequired[int]
    on_demand: NotRequired[int]
    groups: NotRequired[list[int]]
    bandwidth: NotRequired[int]
    bandwidth_dmin: NotRequired[int]
    bandwidth_down: NotRequired[int]
    bandwidth_dmax: NotRequired[int]
    adapt_qos_period: NotRequired[int]
    adapt_qos_up: NotRequired[int]
    qos_group: NotRequired[str]
    border: NotRequired[str]
    extended_ipsec_anti_replay: NotRequired[str]
    extended_ipsec_antireplay: NotRequired[str]
    ipv6_strict_control: NotRequired[int]
    gre_in_udp: NotRequired[str]
    eaar: NotRequired[str]
    management_gateway: NotRequired[str]
    management_region: NotRequired[str]
    site_type: NotRequired[str]
    unknown_attr_len: NotRequired[int]


class TlocPath(TypedDict):
    """Status and attributes of a path received from or advertised to one peer."""

    tenant_id: NotRequired[int]
    tenant_name: NotRequired[str]
    status: NotRequired[list[str]]
    loss_reason: NotRequired[str]
    lost_to_peer: NotRequired[str]
    lost_to_path_id: NotRequired[int]
    attributes: NotRequired[TlocAttributes]


class Tloc(TypedDict):
    """TLOC with any received and advertised paths."""

    received_from: NotRequired[dict[NeighborAddress, TlocPath]]
    advertised_to: NotRequired[dict[NeighborAddress, TlocPath]]


class ShowSdwanOmpTlocsResult(TypedDict):
    """TLOCs keyed by system IP, color, and encapsulation."""

    tlocs: dict[TlocIp, dict[Color, dict[Encapsulation, Tloc]]]


_PATH = {
    "status": "csv",
    "tenant-name": "text",
    "loss-reason": "text",
    "lost-to-peer": "ip",
    "lost-to-path-id": "number",
}
_ENCAP = {
    "attribute-type": "text",
    "encap-key": "text",
    "encap-proto": "protocol",
    "encap-spi": "number",
    "encap-auth": "csv",
    "encap-encrypt": "text",
}
_TRANSPORT = {
    "bfd-status": "text",
    "domain-id": "number",
    "site-id": "number",
    "overlay-id": "number",
    "preference": "number",
    "device-group": "text",
    "region-id": "text",
    "mrf-route-originator": "text",
    "affinity-group": "text",
    "tag": "text",
    "stale": "text",
    "weight": "number",
    "version": "number",
    "gen-id": "text",
    "carrier": "text",
    "restrict": "number",
    "on-demand": "number",
    "groups": "groups",
    "bandwidth": "number",
    "bandwidth-dmin": "number",
    "bandwidth-down": "number",
    "bandwidth-dmax": "number",
    "adapt-qos-period": "number",
    "adapt-qos-up": "number",
    "qos-group": "text",
    "border": "text",
    # Received and advertised paths spell this label differently.
    "extended-ipsec-anti-replay": "text",
    "extended-ipsec-antireplay": "text",
    "ipv6-strict-control": "number",
    "gre-in-udp": "text",
    "eaar": "text",
    "management-gateway": "text",
    "management-region": "text",
    "site-type": "text",
    "unknown-attr-len": "number",
}


_SECTIONS = {"RECEIVED FROM:", "ADVERTISED TO:"}


def _endpoint(rows: deque[str], kind: str, ports: dict[str, int]) -> None:
    address = read_field(rows, f"{kind}-ip", r"[\da-fA-F.:]+")
    if address in ports:
        msg = f"Duplicate {kind}-ip {address}"
        raise ValueError(msg)
    ports[address] = read_number(rows, f"{kind}-port")


def _attributes(rows: deque[str]) -> TlocAttributes:
    attributes = cast(TlocAttributes, read_properties(rows, _ENCAP))
    while rows and rows[0].split()[0] in {"public-ip", "private-ip"}:
        if rows[0].startswith("public-ip"):
            _endpoint(rows, "public", attributes.setdefault("public_ports", {}))
        else:
            _endpoint(rows, "private", attributes.setdefault("private_ports", {}))
    attributes.update(cast(TlocAttributes, read_properties(rows, _TRANSPORT)))
    return attributes


def _add_path(rows: deque[str], peers: dict[str, TlocPath]) -> None:
    tenant = read_properties(rows, {"tenant-id": "number"})
    peer = read_field(rows, "peer", IPV4_ADDRESS)
    if peer in peers:
        msg = f"Duplicate TLOC peer: {peer}"
        raise ValueError(msg)
    path = cast(TlocPath, tenant | read_properties(rows, _PATH))
    if rows and rows[0] == "Attributes:":
        rows.popleft()
        if attributes := _attributes(rows):
            path["attributes"] = attributes
    peers[peer] = path


def _read_paths(rows: deque[str], tloc: Tloc) -> None:
    while rows and rows[0] in _SECTIONS:
        if rows.popleft() == "RECEIVED FROM:":
            peers = tloc.setdefault("received_from", {})
        else:
            peers = tloc.setdefault("advertised_to", {})
        _add_path(rows, peers)
        while rows and rows[0].split()[0] in {"tenant-id", "peer"}:
            _add_path(rows, peers)


@register(OS.CISCO_VIPTELA, "show omp tlocs")
@register(OS.CISCO_IOSXE, "show sdwan omp tlocs")
class ShowSdwanOmpTlocsParser(
    BaseParser[ShowSdwanOmpTlocsResult, "ShowSdwanOmpTlocsResultWithNulls"]
):
    """Read each TLOC and its received paths."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SDWAN, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSdwanOmpTlocsResult:
        """Parse OMP TLOC records."""
        # IOS-XE 17.15 prints a stray ")" before one of the labels.
        rows = deque(
            row.lstrip(") ")
            for row in read_rows(output, r"(?:sdwan )?omp tlocs")
            if not SEPARATOR_DASH_RE.fullmatch(row)
        )
        result = ShowSdwanOmpTlocsResult(tlocs={})
        while rows:
            ip = read_field(rows, "tloc entries for", IPV4_ADDRESS)
            color = read_row(rows, r"\S+")[0]
            encapsulation = read_row(rows, r"\S+")[0]
            colors = result["tlocs"].setdefault(ip, {})
            encapsulations = colors.setdefault(color, {})
            if encapsulation in encapsulations and (
                not rows or rows[0] not in _SECTIONS
            ):
                msg = f"Duplicate TLOC: {ip} {color} {encapsulation}"
                raise ValueError(msg)
            tloc = encapsulations.setdefault(encapsulation, Tloc())
            _read_paths(rows, tloc)
        if not result["tlocs"]:
            raise ValueError("No OMP TLOCs found")
        return result
