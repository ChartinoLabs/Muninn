"""Parse IOS-XE 'show nve vni <vni> detail' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import (
    Fields,
    add,
    cells,
    interface,
    present,
    read_field,
)
from muninn.parsers.iosxe._nve import (
    COLUMN_TOKEN,
    NveStatistics,
    addresses,
    detail_lines,
    statistics,
)
from muninn.parsers.iosxe.show_nve_vni import Vni
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import AddressFamily
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nve_vni_detail import ShowNveVniDetailResultWithNulls


class VtepInfo(TypedDict):
    """Local VTEP or core IRB information."""

    l3vni: NotRequired[int]
    vrf_name: NotRequired[str]
    vlan: NotRequired[int]
    v4_topo_id: NotRequired[str]
    v6_topo_id: NotRequired[str]
    local_vtep: NotRequired[list[str]]
    local_routing: NotRequired[str]
    svi_if_handler: NotRequired[str]
    svi_mac: NotRequired[str]
    ipv4_trm_mdt_group: NotRequired[str]
    ipv6_trm_mdt_group: NotRequired[str]


class VniDetail(TypedDict):
    """VNI summary row and the sections printed below it."""

    interface: str
    vni: int
    multicast_groups: NotRequired[list[str]]
    vni_state: NotRequired[str]
    mode: NotRequired[str]
    vlan: NotRequired[int]
    cfg: NotRequired[str]
    vrf: NotRequired[str]
    irb_state: NotRequired[dict[AddressFamily, str]]
    trm_state: NotRequired[dict[AddressFamily, str]]
    down_reasons: NotRequired[list[str]]
    local_vtep_info: NotRequired[VtepInfo]
    core_irb_info: NotRequired[VtepInfo]
    statistics: NotRequired[NveStatistics]


class ShowNveVniDetailResult(TypedDict):
    """VNI details by VXLAN network identifier."""

    vnis: dict[Vni, VniDetail]


_HEADER = "Interface VNI Multicast-group VNI state Mode VLAN cfg vrf"
_FIELDS: Fields = {
    "L3VNI": ("l3vni", int),
    "VRF name": ("vrf_name", str),
    "VLAN": ("vlan", int),
    "V4TopoID": ("v4_topo_id", str),
    "V6TopoID": ("v6_topo_id", str),
    "Local VTEP": ("local_vtep", addresses),
    "Local routing": ("local_routing", str),
    "SVI if handler": ("svi_if_handler", str),
    "SVI MAC": ("svi_mac", str),
    "IPv4 TRM mdt group": ("ipv4_trm_mdt_group", str),
    "IPv6 TRM mdt group": ("ipv6_trm_mdt_group", str),
}
_STATE = re.compile(r"\S+ VNI (IRB|TRM) state: *(.*)")
_LOCAL = re.compile(r"\S+ VNI local VTEP info:")


def _columns(line: str, starts: list[int]) -> list[str]:
    """Use the header for sparse rows, including a multiword VNI state."""
    tokens = list(COLUMN_TOKEN.finditer(line))
    if len(tokens) < len(starts) or all(
        t.start() in starts or starts[-5] < t.start() < starts[-4] for t in tokens
    ):
        return cells(line, starts)
    # In a full row, an overlong value can shift the remaining columns.
    values = [t[0] for t in tokens]
    state = len(starts) - 5
    return [*values[:state], " ".join(values[state:-4]), *values[-4:]]


def _row(rows: list[str]) -> tuple[str, dict[str, object]]:
    header = rows.pop(0)
    # "VNI state" is the only two-word column heading.
    starts = [m.start() for m in re.finditer(r"\S+", header) if m[0] != "state"]
    line = rows.pop(0)
    try:
        if line.endswith("\\") and rows:
            name, vni, groups = line[:-1].split(maxsplit=2)
            rest = rows.pop(0)
            line += "\n" + rest
            state, mode, vlan, cfg, vrf = _columns(rest, starts[3:])
            if not any((mode, vlan, cfg, vrf)):
                raise ValueError
        else:
            name, vni, groups, state, mode, vlan, cfg, vrf = _columns(line, starts)
        if not INTERFACE_NAME_RE.fullmatch(name) or not vni.isdecimal():
            raise ValueError
        entry: dict[str, object] = {"interface": interface(name), "vni": int(vni)}
        if ips := addresses(groups):
            entry["multicast_groups"] = ips
        for key, value in (
            ("vni_state", state),
            ("mode", mode),
            ("cfg", cfg),
            ("vrf", vrf),
        ):
            if present(value):
                entry[key] = value
        if present(vlan):
            entry["vlan"] = int(vlan)
    except ValueError as exc:
        raise ValueError(f"Invalid VNI row: {line}") from exc
    return vni, entry


def _states(value: str, line: str) -> dict[str, str]:
    states: dict[str, str] = {}
    for item in value.split(", "):
        family, sep, state = item.partition(" ")
        if not sep or not state:
            raise ValueError(f"Invalid VNI state: {line}")
        if present(state):
            add(states, family, state, line)
    return states


def _add_reason(entry: dict[str, object], reasons: list[str], line: str) -> None:
    if present(line):
        if not reasons:
            add(entry, "down_reasons", reasons, line)
        reasons.append(line)


def _sections(entry: dict[str, object], rows: list[str]) -> None:
    info: dict[str, object] | None = None
    reasons: list[str] | None = None
    for index, line in enumerate(rows):
        line = line.strip()
        if line == "VNI Detailed statistics:":
            entry["statistics"] = statistics(rows[index + 1 :])
            break
        if not line:
            reasons = None
        elif line == "VNI down reason:":
            reasons = []
        elif match := _STATE.fullmatch(line):
            if present(match[2]) and (states := _states(match[2], line)):
                add(entry, match[1].lower() + "_state", states, line)
        elif line == "Core IRB info:" or _LOCAL.fullmatch(line):
            key = "core_irb_info" if line == "Core IRB info:" else "local_vtep_info"
            info = {}
            add(entry, key, info, line)
            reasons = None
        elif reasons is not None:
            _add_reason(entry, reasons, line)
        elif info is not None:
            read_field(info, _FIELDS, line)
        else:
            raise ValueError(f"Invalid VNI detail: {line}")


@register(
    OS.CISCO_IOSXE,
    r"show nve vni (?P<vni>\d+) detail",
    doc_template="show nve vni <vni> detail",
)
class ShowNveVniDetailParser(
    BaseParser[ShowNveVniDetailResult, "ShowNveVniDetailResultWithNulls"]
):
    """Parse NVE VNI details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VXLAN})

    @classmethod
    def parse(cls, output: str) -> ShowNveVniDetailResult:
        """Read the VNI row, optional state and VTEP sections, and counters."""
        rows = detail_lines(output, keep_breaks=True)
        if len(rows) < 2 or " ".join(rows[0].split()) != _HEADER:
            raise ValueError(f"Missing VNI header or row: {rows[:1]}")
        vni, entry = _row(rows)
        _sections(entry, rows)
        return {"vnis": {vni: cast(VniDetail, entry)}}
