"""Parser for 'show sdwan omp tlocs' on IOS-XE."""

from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

from ._sdwan import read_field, read_number, read_properties, read_row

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
    qos_group: NotRequired[str]
    border: NotRequired[str]
    unknown_attr_len: NotRequired[int]


class TlocPath(TypedDict):
    """Status and attributes received from one peer."""

    status: NotRequired[list[str]]
    loss_reason: NotRequired[str]
    lost_to_peer: NotRequired[str]
    lost_to_path_id: NotRequired[int]
    attributes: NotRequired[TlocAttributes]


class Tloc(TypedDict):
    """TLOC with any received paths."""

    received_from: NotRequired[dict[NeighborAddress, TlocPath]]


class ShowSdwanOmpTlocsResult(TypedDict):
    """TLOCs keyed by system IP, color, and encapsulation."""

    tlocs: dict[TlocIp, dict[Color, dict[Encapsulation, Tloc]]]


_PATH = {
    "status": "csv",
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
    "qos-group": "text",
    "border": "text",
    "unknown-attr-len": "number",
}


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


def _add_path(rows: deque[str], tloc: Tloc) -> None:
    peer = read_field(rows, "peer", IPV4_ADDRESS)
    peers = tloc.setdefault("received_from", {})
    if peer in peers:
        msg = f"Duplicate TLOC peer: {peer}"
        raise ValueError(msg)
    path = cast(TlocPath, read_properties(rows, _PATH))
    if rows and rows[0] == "Attributes:":
        rows.popleft()
        if attributes := _attributes(rows):
            path["attributes"] = attributes
    peers[peer] = path


def _read_paths(rows: deque[str], tloc: Tloc) -> None:
    if rows and rows[0] == "RECEIVED FROM:":
        rows.popleft()
        while rows and not rows[0].startswith("tloc entries for "):
            if rows[0] == "RECEIVED FROM:":
                rows.popleft()
            _add_path(rows, tloc)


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
        rows = deque(
            line.strip()
            for line in output.splitlines()
            if line.strip() and not SEPARATOR_DASH_RE.fullmatch(line.strip())
        )
        result = ShowSdwanOmpTlocsResult(tlocs={})
        while rows:
            ip = read_field(rows, "tloc entries for", IPV4_ADDRESS)
            color = read_row(rows, r"\S+")[0]
            encapsulation = read_row(rows, r"\S+")[0]
            colors = result["tlocs"].setdefault(ip, {})
            encapsulations = colors.setdefault(color, {})
            if encapsulation in encapsulations and (
                not rows or rows[0] != "RECEIVED FROM:"
            ):
                msg = f"Duplicate TLOC: {ip} {color} {encapsulation}"
                raise ValueError(msg)
            tloc = encapsulations.setdefault(encapsulation, Tloc())
            _read_paths(rows, tloc)
        if not result["tlocs"]:
            raise ValueError("No OMP TLOCs found")
        return result
