"""Parse 'show nve vni interface <interface> detail' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag

from ._fabric import Field, blocks, interface, read_fields, reported
from ._nve import Vni, VniEntry, add_vni

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_nve_vni_interface_detail import (
        ShowNveVniInterfaceDetailResultWithNulls,
    )


class VniDetail(VniEntry, total=False):
    """VNI provisioning and SVI state."""

    provision_state: str
    vlan_bd: int
    svi_state: str
    vrf_id: int
    l3_vni: int
    dci_multicast_group: str


class ShowNveVniInterfaceDetailResult(TypedDict):
    """VNI details by interface and VNI, scoped by VRF when shown."""

    vnis: NotRequired[dict[InterfaceName, dict[Vni, VniDetail]]]
    vrfs: NotRequired[dict[VrfName, dict[InterfaceName, dict[Vni, VniDetail]]]]


_FIELDS: dict[str, Field] = {
    "NVE-Interface": ("interface", interface),
    "Mcast-Addr": ("multicast_group", str),
    "VNI State": ("state", str),
    "Mode": ("mode", str),
    "VNI Type": ("type", str),
    "VNI Flags": ("flags", str),
    "DCI Mcast-Addr": ("dci_multicast_group", str),
    "Provision State": ("provision_state", str),
    "Vlan-BD": ("vlan_bd", int),
    "SVI State": ("svi_state", str),
}


def _svi(entry: VniDetail, value: str) -> None:
    match = re.fullmatch(
        r"([^\[]+?)(?:\s+\[vrf-id: ([^\]]+)\])?(?:\s+\[L3VNI: ([^\]]+)\])?", value
    )
    if not match:
        raise ValueError(f"Invalid SVI State: {value}")
    if reported(match[1]):
        entry["svi_state"] = match[1]
    try:
        if match[2] and reported(match[2]):
            entry["vrf_id"] = int(match[2])
        if match[3] and reported(match[3]):
            entry["l3_vni"] = int(match[3])
    except ValueError as error:
        raise ValueError(f"Invalid SVI State: {value}") from error


@register(
    OS.CISCO_NXOS,
    r"show nve vni interface (?P<interface>nve\s?\d+) detail",
    doc_template="show nve vni interface <interface> detail",
)
class ShowNveVniInterfaceDetailParser(
    BaseParser[
        ShowNveVniInterfaceDetailResult, "ShowNveVniInterfaceDetailResultWithNulls"
    ]
):
    """Parse 'show nve vni interface <interface> detail' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VXLAN})

    @classmethod
    def parse(cls, output: str) -> ShowNveVniInterfaceDetailResult:
        """Parse each labeled VNI block."""
        vnis: dict[str, dict[str, VniDetail]] = {}
        vrfs: dict[str, dict[str, dict[str, VniDetail]]] = {}
        for header, lines in blocks(output, "VNI:"):
            vni = header.partition(":")[2].strip()
            fields = read_fields(lines, _FIELDS)
            if not vni.isdecimal() or "interface" not in fields:
                raise ValueError(f"Incomplete VNI block: {header}")
            local = str(fields.pop("interface"))
            kind = str(fields.pop("type", ""))
            entry = cast(VniDetail, fields)
            if "svi_state" in entry:
                _svi(entry, entry.pop("svi_state"))
            add_vni(vnis, vrfs, local, vni, kind, entry, f"{header} VNI Type: {kind}")
        result = ShowNveVniInterfaceDetailResult()
        if vnis:
            result["vnis"] = vnis
        if vrfs:
            result["vrfs"] = vrfs
        return result
