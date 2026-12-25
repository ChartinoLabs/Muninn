"""Shared OSPF link descriptors and attributes in IOS-XR LSLIB tables."""

import re
from typing import Annotated, NotRequired, TypedDict

from muninn.patterns import IPV4_ADDRESS
from muninn.schema import SchemaDoc

from ._igp_lines import NUMBER, Lines, numbers

Identifier = Annotated[str, SchemaDoc("LSLIB identifier following the I code.")]
InterfaceAddress = Annotated[str, SchemaDoc("Local interface IPv4 address.")]


class Node(TypedDict):
    """Node descriptor in an OSPF link NLRI."""

    as_number: str
    bgp_identifier: str
    area_id: str
    router_id: str


class Attributes(TypedDict, total=False):
    """Link IDs, metric, and opaque attribute bytes."""

    local_id: int
    remote_id: int
    metric: int
    opaque_link_attr: str


class Link(TypedDict):
    """Link descriptors keyed by identifier and interface addresses."""

    nlri_type_code: str
    protocol_code: str
    local_node: Node
    remote_node: Node
    attributes: NotRequired[Attributes]


def _node_pattern(side: str) -> str:
    return (
        rf"\[c(?P<{side}_asn>\d+(?:\.\d+)?)\]"
        rf"\[b(?P<{side}_bgp>{IPV4_ADDRESS})\]"
        rf"\[a(?P<{side}_area>{IPV4_ADDRESS})\]"
        rf"\[r(?P<{side}_router>{IPV4_ADDRESS})\]"
    )


DESCRIPTOR = (
    r"\[(?P<type>\w+)\]\[(?P<protocol>\w+)\]\[I(?P<identifier>[^\]]+)\]"
    rf"\[N{_node_pattern('local')}\]\[R{_node_pattern('remote')}\]"
    rf"\[L\[i(?P<local>{IPV4_ADDRESS})\]\[n(?P<peer>{IPV4_ADDRESS})\]\]"
)


def link_lines(output: str) -> Lines:
    """Rejoin wrapped compact descriptors before reading the code legend."""
    lines = Lines(re.sub(r"(?<=\])[ \t]*\r?\n[ \t]*(?=\[(?:N|R|L)\[)", "", output))
    _read_legend(lines)
    return lines


def _read_legend(lines: Lines) -> None:
    """Consume the prefix code legend, stopping before the first link."""
    lines.require("Prefix codes: E link, .+")
    for label in (
        "I Identifier",
        "L1/L2 ISIS level-1/level-2",
        "a area-ID",
        "c confed-ID/ASN",
        "i if-address",
        "d designated router address",
        "e endpoint-ip",
        "di discriminator",
    ):
        lines.require(label + ", .+")
    lines.take(r"\* placeholder node")


def _node(row: re.Match[str], side: str) -> Node:
    return Node(
        as_number=row[f"{side}_asn"],
        bgp_identifier=row[f"{side}_bgp"],
        area_id=row[f"{side}_area"],
        router_id=row[f"{side}_router"],
    )


def link_descriptors(row: re.Match[str]) -> Link:
    """Decode the compact NLRI, including both node descriptors."""
    return Link(
        nlri_type_code=row["type"],
        protocol_code=row["protocol"],
        local_node=_node(row, "local"),
        remote_node=_node(row, "remote"),
    )


def read_attributes(lines: Lines, link: Link) -> None:
    """Join the wrapped bytes without changing their dotted representation."""
    row = lines.take(
        rf"Attributes: Link ID: Local:{NUMBER} Remote:{NUMBER}, metric: {NUMBER}"
        r"(, Opaque-link-attr:)?"
    )
    if not row:
        return
    attributes = link["attributes"] = Attributes(
        **numbers(local_id=row[1], remote_id=row[2], metric=row[3])
    )
    if row[4]:
        octets = r"[\da-fA-F]{2}(?:\.[\da-fA-F]{2})*"
        value = lines.require(octets)[0]
        while continuation := lines.take(r"\." + octets):
            value += continuation[0]
        attributes["opaque_link_attr"] = value
