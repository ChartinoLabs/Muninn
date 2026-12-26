"""Parse IOS-XE module host interface status."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines, read_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_subslot_module_host_if_status import (  # noqa: E501
        ShowPlatformHardwareSubslotModuleHostIfStatusResultWithNulls,
    )


class GlobalInfo(TypedDict):
    """NPU MAC addresses, transmit priority, VLAN IDs, and MTU."""

    cp_mac: NotRequired[str]
    ffp_mac: NotRequired[str]
    fc_mac: NotRequired[str]
    module_mac: NotRequired[str]
    dsp_mac: NotRequired[str]
    tx_priority: NotRequired[str]
    cp_vlan_id: NotRequired[str]
    ffp_lp_vlan_id: NotRequired[str]
    ffp_hp1_vlan_id: NotRequired[str]
    ffp_hp2_vlan_id: NotRequired[str]
    fc_vlan_id: NotRequired[str]
    max_mtu: NotRequired[int]


class ShowPlatformHardwareSubslotModuleHostIfStatusResult(TypedDict):
    """Host interface NPU information."""

    npu_global_info: GlobalInfo


_LABELS = {
    "CP_MAC": "cp_mac",
    "FFP_MAC": "ffp_mac",
    "FC_MAC": "fc_mac",
    "Module_MAC": "module_mac",
    "DSP_MAC": "dsp_mac",
    "TX PRIORITY": "tx_priority",
    "CP VLAN ID": "cp_vlan_id",
    "FFP LP VLAN ID": "ffp_lp_vlan_id",
    "FFP HP1 VLAN ID": "ffp_hp1_vlan_id",
    "FFP HP2 VLAN ID": "ffp_hp2_vlan_id",
    "FC VLAN ID": "fc_vlan_id",
    "Max MTU": "max_mtu",
}


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware subslot (?P<subslot>\d+/\d+) module host-if status",
    doc_template="show platform hardware subslot <subslot> module host-if status",
)
class ShowPlatformHardwareSubslotModuleHostIfStatusParser(
    BaseParser[
        ShowPlatformHardwareSubslotModuleHostIfStatusResult,
        "ShowPlatformHardwareSubslotModuleHostIfStatusResultWithNulls",
    ]
):
    """Parse module host interface status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformHardwareSubslotModuleHostIfStatusResult:
        """Read module host interface status."""
        lines = cli_lines(output)
        if not lines or lines[0] != "NPU global_info:":
            raise ValueError(f"Expected NPU information: {lines[:1]}")
        rows: dict[str, str] = {}
        for line in lines[1:]:
            if line.startswith("Max MTU "):
                line = line.replace("Max MTU ", "Max MTU: ", 1)
            label = " ".join(line.partition(":")[0].split())
            add(rows, label, line, line)
        info = read_fields(list(rows.values()), _LABELS, {"max_mtu"}, strict=True)
        if not info:
            raise ValueError("Missing NPU information")
        return {"npu_global_info": cast(GlobalInfo, info)}
