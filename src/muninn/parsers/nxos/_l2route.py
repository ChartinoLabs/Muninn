"""Shared route columns in NX-OS L2RIB tables."""

import re
from typing import Annotated, NotRequired, TypedDict

from muninn.patterns import INTERFACE_NAME_RE, MAC_ADDRESS
from muninn.schema import SchemaDoc

from ._fabric import interface, reported

Topology = Annotated[str, SchemaDoc("L2RIB topology ID.")]
MacAddress = Annotated[str, SchemaDoc("MAC address.")]
HostAddress = Annotated[str, SchemaDoc("Host IP address.")]
NextHop = Annotated[
    str, SchemaDoc("Next-hop address, interface, or local disposition.")
]

MAC = rf"\s*(\d+)\s+({MAC_ADDRESS})\s+"
COLUMNS = r"(?P<producer>\S+)\s+(?P<flags>\S+)\s+(?P<sequence>\S+)\s+"


class Route(TypedDict):
    """Producer, flags, and sequence number for an L2RIB route."""

    producer: NotRequired[str]
    flags: NotRequired[str]
    sequence_number: NotRequired[int]


def route_fields(row: re.Match[str], entry: Route) -> None:
    """Preserve combined flag codes, stripping the trailing list delimiter."""
    if reported(row["producer"]):
        entry["producer"] = row["producer"]
    if reported(row["flags"]):
        entry["flags"] = row["flags"].rstrip(",")
    if reported(row["sequence"]):
        if not row["sequence"].isdecimal():
            raise ValueError(f"Invalid sequence number: {row[0]}")
        entry["sequence_number"] = int(row["sequence"])


def next_hop(value: str) -> str:
    """Expand interface names without changing addresses or dispositions."""
    return interface(value) if INTERFACE_NAME_RE.fullmatch(value) else value
