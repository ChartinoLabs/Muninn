"""Parse 'show vdc detail' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_vdc_detail import ShowVdcDetailResultWithNulls


VdcId = Annotated[str, SchemaDoc("Virtual device context ID.")]


class VdcDetail(TypedDict, total=False):
    """Settings and lifecycle details reported for one VDC."""

    name: str
    state: str
    mac_address: str
    ha_policy: str
    dual_sup_ha_policy: str
    boot_order: int
    cpu_share: int
    cpu_share_percent: int
    create_time: str
    reload_count: int
    uptime: str
    restart_count: int
    restart_time: str
    type: str
    supported_linecards: list[str]


class ShowVdcDetailResult(TypedDict):
    """Switchwide mode and individual VDCs."""

    switchwide_mode: list[str]
    vdcs: dict[VdcId, VdcDetail]


_FIELDS = {
    "vdc name": "name",
    "vdc state": "state",
    "vdc mac address": "mac_address",
    "vdc ha policy": "ha_policy",
    "vdc dual-sup ha policy": "dual_sup_ha_policy",
    "vdc boot Order": "boot_order",
    "CPU Share": "cpu_share",
    "CPU Share Percentage": "cpu_share_percent",
    "vdc create time": "create_time",
    "vdc reload count": "reload_count",
    "vdc uptime": "uptime",
    "vdc restart count": "restart_count",
    "vdc restart time": "restart_time",
    "vdc type": "type",
    "vdc supported linecards": "supported_linecards",
}


def _field(entry: dict[str, object], line: str) -> None:
    label, sep, value = line.partition(": ")
    key = _FIELDS.get(label)
    if not key or not sep:
        raise ValueError(f"Invalid VDC detail: {line}")
    value = value.strip()
    if key == "cpu_share_percent":
        value = value.removesuffix("%")
    if placeholder(value):
        return
    if key in {
        "boot_order",
        "cpu_share",
        "cpu_share_percent",
        "reload_count",
        "restart_count",
    }:
        if not value.isdecimal():
            raise ValueError(f"Invalid VDC number: {line}")
        insert(entry, key, int(value), line)
    elif key == "supported_linecards":
        insert(entry, key, value.split(), line)
    else:
        insert(entry, key, value, line)


@register(OS.CISCO_NXOS, "show vdc detail")
class ShowVdcDetailParser(
    BaseParser[ShowVdcDetailResult, "ShowVdcDetailResultWithNulls"]
):
    """Read VDC policies, CPU shares, and uptime."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowVdcDetailResult:
        """Parse 'show vdc detail' output."""
        vdcs: dict[str, VdcDetail] = {}
        entry: dict[str, object] | None = None
        mode = None
        for line in lines(output, "show vdc detail"):
            if line.startswith("Switchwide mode is "):
                if mode is not None:
                    raise ValueError(f"Duplicate switchwide mode: {line}")
                mode = line.split()[3:]
            elif match := re.fullmatch(r"vdc id: (\d+)", line):
                entry = {}
                insert(vdcs, match[1], cast(VdcDetail, entry), line)
            elif entry is not None:
                _field(entry, line)
            else:
                raise ValueError(f"Expected VDC heading: {line}")
        if not vdcs or not mode:
            raise ValueError("Missing VDC details")
        return ShowVdcDetailResult(switchwide_mode=mode, vdcs=vdcs)
