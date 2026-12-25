"""Parse IOS-XE show mpls mldp root."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._mpls import LDP_ID, NUMBER, MplsLines
from muninn.parsers.iosxe._multicast import unset
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, NeighborAddress, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_mldp_root import ShowMplsMldpRootResultWithNulls

RootAddress = Annotated[str, SchemaDoc("mLDP root node address.")]


class RootNode(TypedDict, total=False):
    """Root reachability and LDP neighbor identifiers by path and interface."""

    metric: int
    distance: int
    interface: str
    via: str
    fec_count: int
    path_count: int
    paths: dict[NeighborAddress, dict[InterfaceName, str]]


ShowMplsMldpRootResult = dict[RootAddress, RootNode]


_PATH = (
    rf"Path\(s\)\s*:\s*({IPV4_ADDRESS})\s+LDP nbr:\s*({LDP_ID})\s+({INTERFACE_NAME})"
)


def _root(lines: MplsLines) -> RootNode:
    entry = RootNode()
    if (row := lines.accept(rf"Metric\s*:\s*{NUMBER}")) and row[1]:
        entry["metric"] = int(row[1])
    if (row := lines.accept(rf"Distance\s*:\s*{NUMBER}")) and row[1]:
        entry["distance"] = int(row[1])
    if row := lines.accept(r"Interface\s*:\s*(\S+)(?: \(via (.+)\))?"):
        if not unset(row[1]):
            entry["interface"] = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
        if row[2] and not unset(row[2]):
            entry["via"] = row[2]
    if (row := lines.accept(rf"FEC count\s*:\s*{NUMBER}")) and row[1]:
        entry["fec_count"] = int(row[1])
    if (row := lines.accept(rf"Path count\s*:\s*{NUMBER}")) and row[1]:
        entry["path_count"] = int(row[1])
        if not entry["path_count"]:
            entry["paths"] = {}
    while path := lines.accept(_PATH):
        interfaces = entry.setdefault("paths", {}).setdefault(path[1], {})
        add(
            interfaces,
            canonical_interface_name(path[3], os=OS.CISCO_IOSXE),
            path[2],
            path[0],
        )
    return entry


@register(OS.CISCO_IOSXE, "show mpls mldp root")
class ShowMplsMldpRootParser(
    BaseParser[ShowMplsMldpRootResult, "ShowMplsMldpRootResultWithNulls"]
):
    """Parse show mpls mldp root."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowMplsMldpRootResult:
        """Associate path rows with the preceding root node."""
        lines = MplsLines(output)
        roots: ShowMplsMldpRootResult = {}
        while lines.line:
            header = lines.take(rf"Root node\s*:\s*({IPV4_ADDRESS})")
            add(roots, header[1], _root(lines), header[0])
        if not roots:
            raise ValueError("No mLDP roots")
        return roots
