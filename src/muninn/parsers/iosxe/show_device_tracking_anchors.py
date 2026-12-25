"""Parse IOS-XE show device-tracking anchors output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import MISSING, NUMBER, present, report_lines
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import IP_ADDRESS, Lines
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_device_tracking_anchors import (
        ShowDeviceTrackingAnchorsResultWithNulls,
    )

AnchorAddress = Annotated[str, SchemaDoc("Anchor IP address.")]


class Anchor(TypedDict):
    """Forwarding identifiers of an anchor."""

    index: NotRequired[int]
    mac_address: NotRequired[str]
    l2vni: NotRequired[int]


class AnchorVlan(TypedDict):
    """Readiness and overlay configuration for a VLAN."""

    status: NotRequired[str]
    l3vni: NotRequired[int]
    rmac: NotRequired[str]
    tunnel_source: NotRequired[str]
    num_anchors: NotRequired[int]
    anchors: NotRequired[dict[AnchorAddress, Anchor]]


class ShowDeviceTrackingAnchorsResult(TypedDict):
    """Anchors grouped by VLAN."""

    vlans: dict[VlanId, AnchorVlan]


def _anchors(lines: Lines) -> dict[str, Anchor]:
    anchors: dict[str, Anchor] = {}
    while row := lines.take(
        rf"({NUMBER})\s+({IP_ADDRESS})\s+({MAC_ADDRESS}|{MISSING})(?:\s+({NUMBER}))?"
    ):
        entry = Anchor()
        if row[1].isdecimal():
            entry["index"] = int(row[1])
        if present(row[3]):
            entry["mac_address"] = row[3]
        if row[4] and row[4].isdecimal():
            entry["l2vni"] = int(row[4])
        add(anchors, row[2], entry, row[0])
    return anchors


def _vlan(lines: Lines) -> AnchorVlan:
    vlan = AnchorVlan()
    if status := lines.value(r"Status\s*:\s*(.+)"):
        vlan["status"] = status
    if (vni := lines.number(r"L3VNI\s*:\s*(\S+)")) is not None:
        vlan["l3vni"] = vni
    if mac := lines.value(r"RMAC\s*:\s*(\S+)"):
        vlan["rmac"] = mac
    if source := lines.value(r"Tunnel-Src\s*:\s*(\S+)"):
        vlan["tunnel_source"] = source
    if (count := lines.number(r"Num anchors\s*:\s*(\S+)")) is not None:
        vlan["num_anchors"] = count
    if lines.take(r"#\s+Anchor IP\s+Anchor MAC\s+L2VNI"):
        vlan["anchors"] = _anchors(lines)
    return vlan


@register(
    OS.CISCO_IOSXE,
    r"show device-tracking anchors vlan (?P<vlan>\d+)",
    doc_template="show device-tracking anchors vlan <vlan>",
)
@register(OS.CISCO_IOSXE, "show device-tracking anchors")
class ShowDeviceTrackingAnchorsParser(
    BaseParser[
        ShowDeviceTrackingAnchorsResult, "ShowDeviceTrackingAnchorsResultWithNulls"
    ]
):
    """Parse show device-tracking anchors."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDeviceTrackingAnchorsResult:
        """Read the CLI output."""
        lines = report_lines(output, r"show device-tracking anchors(?: vlan \d+)?")
        result = ShowDeviceTrackingAnchorsResult(vlans={})
        while lines.next_line:
            row = lines.expect(r"VLAN (\d+)")
            vlan = _vlan(lines)
            if not vlan:
                raise ValueError(
                    f"Missing anchor settings after {row[0]}: {lines.next_line}"
                )
            add(result["vlans"], row[1], vlan, row[0])
        return result
