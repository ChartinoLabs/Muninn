"""Parse IOS-XE show mpls forwarding-table detail."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._l2vpn import interface
from ._mpls import NUMBER, PLACEHOLDER, MplsLines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mpls_forwarding_table_detail import (
        ShowMplsForwardingTableDetailResultWithNulls,
    )


LocalLabel = Annotated[str, SchemaDoc("Local MPLS label.")]


class ForwardingPath(TypedDict):
    """Outgoing label, encapsulation, and switching details."""

    outgoing_label: NotRequired[str]
    prefix_or_id: str
    bytes_switched: NotRequired[int]
    outgoing_interface: NotRequired[str]
    next_hop: NotRequired[str]
    mac: NotRequired[int]
    encaps: NotRequired[int]
    mru: NotRequired[int]
    label_stack: NotRequired[list[int]]
    via: NotRequired[str]
    rewrite: NotRequired[str]
    output_feature_configured: NotRequired[bool]
    load_sharing: NotRequired[str]
    slots: NotRequired[list[int]]
    broadcast: NotRequired[bool]


class ForwardingEntry(TypedDict):
    """Paths for a local MPLS label."""

    paths: list[ForwardingPath]


class ShowMplsForwardingTableDetailResult(TypedDict):
    """Labels with and without a printed VPN route."""

    labels: NotRequired[dict[LocalLabel, ForwardingEntry]]
    vrfs: NotRequired[dict[VrfName, dict[LocalLabel, ForwardingEntry]]]


_HEADER = r"Local\s+Outgoing\s+Prefix\s+Bytes Label\s+Outgoing\s+Next Hop"
_COLUMNS = r"Label\s+Label\s+or Tunnel Id\s+Switched\s+interface"
_ROW = (
    rf"(\d+)\s+(\S+(?: Label)?)\s+(\S+(?: \d+ \[\d+\])?)(?:\s+{NUMBER}\s+|\s{{14,}})"
    rf"({INTERFACE_NAME}|aggregate(?:/\S+)?|{PLACEHOLDER})(?:\s+(\S+))?"
)
_ENCAP = (
    rf"MAC/Encaps={NUMBER}/{NUMBER}, MRU={NUMBER}, Label Stack"
    rf"\{{(\d+(?:\s+\d+)*)?\}}(?:, via ({INTERFACE_NAME}))?"
)


def _encapsulation(path: ForwardingPath, row: re.Match[str]) -> None:
    if row[1]:
        path["mac"] = int(row[1])
    if row[2]:
        path["encaps"] = int(row[2])
    if row[3]:
        path["mru"] = int(row[3])
    path["label_stack"] = [int(label) for label in (row[4] or "").split()]
    if row[5]:
        path["via"] = interface(row[5])


def _details(lines: MplsLines, path: ForwardingPath) -> str | None:
    # A long interface may push the next hop onto a continuation line.
    if (
        "next_hop" not in path
        and lines.raw.startswith(" ")
        and (hop := lines.accept(rf"{IPV4_ADDRESS}|point2point"))
    ):
        path["next_hop"] = hop[0]
    if encap := lines.accept(_ENCAP):
        _encapsulation(path, encap)
        if rewrite := lines.accept(r"[a-fA-F0-9]{12,}(?:\s+[a-fA-F0-9]+)?"):
            path["rewrite"] = rewrite[0]
    vpn = lines.accept(r"VPN route: (\S+)")
    if lines.accept("No output feature configured"):
        path["output_feature_configured"] = False
    if load := lines.accept(r"(.+) load-sharing, slots: (\d+(?:\s+\d+)*)"):
        path["load_sharing"] = load[1]
        path["slots"] = [int(slot) for slot in load[2].split()]
    if lines.accept("Broadcast"):
        path["broadcast"] = True
    return vpn[1] if vpn and has_value(vpn[1]) else None


def _path(row: re.Match[str]) -> ForwardingPath:
    path = ForwardingPath(prefix_or_id=row[3])
    if has_value(row[2]):
        path["outgoing_label"] = row[2]
    if row[4]:
        path["bytes_switched"] = int(row[4])
    if has_value(row[5]):
        path["outgoing_interface"] = interface(row[5])
    if row[6] and has_value(row[6]):
        path["next_hop"] = row[6]
    return path


@register(
    OS.CISCO_IOSXE,
    r"show mpls forwarding-table vrf (?P<vrf>[^|\s]+) detail",
    doc_template="show mpls forwarding-table vrf <vrf> detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show mpls forwarding-table labels (?P<label>\d+) detail",
    doc_template="show mpls forwarding-table labels <label> detail",
)
@register(OS.CISCO_IOSXE, "show mpls forwarding-table detail")
class ShowMplsForwardingTableDetailParser(
    BaseParser[
        ShowMplsForwardingTableDetailResult,
        "ShowMplsForwardingTableDetailResultWithNulls",
    ]
):
    """Parse show mpls forwarding-table detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMplsForwardingTableDetailResult:
        """Read show mpls forwarding-table detail output."""
        lines = MplsLines(output)
        result = ShowMplsForwardingTableDetailResult()
        lines.take(_HEADER)
        lines.take(_COLUMNS)
        while lines.line:
            row = lines.take(_ROW)
            path = _path(row)
            vrf = _details(lines, path)
            if vrf:
                labels = result.setdefault("vrfs", {}).setdefault(vrf, {})
            else:
                labels = result.setdefault("labels", {})
            entry = labels.setdefault(row[1], ForwardingEntry(paths=[]))
            if path in entry["paths"]:
                raise ValueError(f"Duplicate forwarding path: {row[0]}")
            entry["paths"].append(path)
            if lines.accept(_HEADER):
                lines.take(_COLUMNS)
                if not lines.line:
                    raise ValueError("Missing forwarding row after repeated header")
        if not result:
            raise ValueError("No MPLS forwarding entries")
        return result
