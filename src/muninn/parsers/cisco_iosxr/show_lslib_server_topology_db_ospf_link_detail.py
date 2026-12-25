"""Parse IOS-XR LSLIB server OSPF link detail."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new
from ._igp_lines import NUMBER, Lines, numbers
from ._lslib_ospf import (
    DESCRIPTOR,
    Identifier,
    InterfaceAddress,
    Link,
    Node,
    link_descriptors,
    link_lines,
    read_attributes,
)

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_lslib_server_topology_db_ospf_link_detail import (  # noqa: E501
        ResultWithNulls,
    )


ProducerId = Annotated[str, SchemaDoc("Producer instance ID.")]


class Detail(Link):
    """NLRI lengths, producer protocols, and link descriptors."""

    prefix_length: int
    nlri_length_bytes: NotRequired[int]
    attribute_length_bytes: NotRequired[int]
    producers: NotRequired[dict[ProducerId, str]]
    nlri_type: str
    protocol: str


class Result(TypedDict):
    """Topology links by identifier, local address, and neighbor address."""

    links: dict[Identifier, dict[InterfaceAddress, dict[NeighborAddress, Detail]]]


def _node(lines: Lines, side: str, node: Node) -> None:
    lines.require(f"{side} Node Descriptor:")
    lines.require("AS Number: " + re.escape(node["as_number"]))
    lines.require("BGP Identifier: " + re.escape(node["bgp_identifier"]))
    lines.require("Area ID: " + re.escape(node["area_id"]))
    lines.require("Router ID IPv4: " + re.escape(node["router_id"]))


def _producers(lines: Lines) -> dict[str, str]:
    producers: dict[str, str] = {}
    while row := lines.take(r"(\S+),\s+(\S+)"):
        check_new(producers, row[1], row[0])
        producers[row[1]] = row[2]
    if not producers:
        raise ValueError(lines.line or "Missing NLRI producer")
    return producers


@register(
    OS.CISCO_IOSXR,
    r"show lslib server topology-db protocol ospf instance-id "
    r"(?P<instance_id>\S+) nlri-type link detail",
    doc_template=(
        "show lslib server topology-db protocol ospf instance-id "
        "<instance-id> nlri-type link detail"
    ),
)
class ShowLslibServerTopologyDbOspfLinkDetailParser(
    BaseParser[Result, "ResultWithNulls"]
):
    """Read OSPF link NLRIs from the LSLIB topology database."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.OSPF}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = link_lines(output)
        result = Result(links={})
        while lines.line:
            row = lines.require(DESCRIPTOR + r"/(?P<length>\d+)")
            addresses = result["links"].setdefault(row["identifier"], {})
            neighbors = addresses.setdefault(row["local"], {})
            check_new(neighbors, row["peer"], row[0])
            link = link_descriptors(row)
            nlri = lines.require(rf"NLRI Length: {NUMBER} bytes")
            attributes = lines.require(rf"Attribute Length: {NUMBER} bytes")
            producers = _producers(lines) if lines.take("Producers:") else None
            detail = Detail(
                **link,
                prefix_length=int(row["length"]),
                **numbers(
                    nlri_length_bytes=nlri[1], attribute_length_bytes=attributes[1]
                ),
                nlri_type=lines.require(r"NLRI Type: (.+)")[1],
                protocol=lines.require(r"Protocol: (.+)")[1],
            )
            if producers:
                detail["producers"] = producers
            # The expanded descriptors repeat the compact NLRI. Verify both copies.
            lines.require("Identifier: " + re.escape(row["identifier"]))
            _node(lines, "Local", link["local_node"])
            _node(lines, "Remote", link["remote_node"])
            lines.require("Link Descriptor:")
            lines.require("Local Interface Address IPv4: " + re.escape(row["local"]))
            lines.require("Neighbor Interface Address IPv4: " + re.escape(row["peer"]))
            read_attributes(lines, detail)
            neighbors[row["peer"]] = detail
        if not result["links"]:
            raise ValueError("Missing OSPF link detail")
        return result
