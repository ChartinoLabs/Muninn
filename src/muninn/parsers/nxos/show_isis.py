"""Parse NX-OS 'show isis' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import AddressFamily, IsisInstance, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._isis import Authentication, Level, TopologyId, authentication
from ._tables import NUMBER, blocks, check_new, fields, insert, lines, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_isis import ShowIsisResultWithNulls


class Family(TypedDict, total=False):
    """Address family settings within a topology."""

    interface_count: int
    distance: int
    adjacency_check: str
    default_information: str


class AttachedBits(TypedDict):
    """Attached bits for one topology and level."""

    att: int
    spf_att: int
    cfg: int
    adv_att: int


class IsisTopology(TypedDict, total=False):
    """Per-family configuration and attached bits."""

    address_families: dict[AddressFamily, Family]
    attached_bits: dict[Level, AttachedBits]


class IsisLevel(Authentication, total=False):
    """Level-specific authentication and SPF timer."""

    next_spf: str


class IsisVrf(TypedDict, total=False):
    """IS-IS operational state in one VRF."""

    vrf_id: int
    system_id: str
    is_type: str
    sap: int
    queue_handle: int
    maximum_lsp_mtu: int
    stateful_ha: str
    graceful_restart: str
    graceful_restart_state: str
    last_graceful_restart_status: str
    start_mode: str
    bfd: dict[AddressFamily, str]
    topology_mode: str
    metric_style_advertise: str
    metric_style_accept: str
    area_addresses: list[str]
    state: str
    disabled_reason: str
    stale_routes_during_non_graceful_controlled_restart: bool
    l3_to_l2_address_resolution: bool
    segment_routing: dict[AddressFamily, str]
    srv6_feature: str
    interfaces: list[str]
    topologies: dict[TopologyId, IsisTopology]
    levels: dict[Level, IsisLevel]


class IsisProcess(TypedDict):
    """IS-IS process identifiers and VRFs."""

    instance_number: str
    uuid: str
    process_id: str
    vrfs: dict[VrfName, IsisVrf]


class ShowIsisResult(TypedDict):
    """IS-IS processes by name."""

    processes: dict[IsisInstance, IsisProcess]


_GENERAL = (
    r"System ID : (?P<system_id>\S+) IS-Type : (?P<is_type>\S+)",
    rf"SAP : (?P<sap>{NUMBER}) Queue Handle : (?P<queue_handle>{NUMBER})",
    rf"Maximum LSP MTU: (?P<maximum_lsp_mtu>{NUMBER})",
    r"Stateful HA (?P<stateful_ha>.+)",
    r"Graceful Restart (?P<graceful_restart>.+)\. "
    r"State: (?P<graceful_restart_state>.+)",
    r"Last graceful restart status : (?P<last_graceful_restart_status>.+)",
    r"Start-Mode (?P<start_mode>.+)",
    r"Topology-mode is (?P<topology_mode>.+)",
    r"Metric-style : advertise\((?P<metric_style_advertise>.+)\), "
    r"accept\((?P<metric_style_accept>.+)\)",
    rf"VRF ID: (?P<vrf_id>{NUMBER})",
    r"SRv6 feature (?P<srv6_feature>.+)",
)
_FAMILY = (
    rf"Number of interface : (?P<interface_count>{NUMBER})",
    r"Adjacency check (?P<adjacency_check>.+)",
    rf"Distance : (?P<distance>{NUMBER})",
    r"Default-information (?P<default_information>.+)",
)


def _settings(line: str, vrf: IsisVrf, process: str) -> bool:
    if m := re.fullmatch(r"(BFD|SR) (\S+) is (.+) for ISIS process: (\S+)", line):
        if m[4] != process:
            raise ValueError(f"Unexpected process: {line}")
        table = (
            vrf.setdefault("bfd", {})
            if m[1] == "BFD"
            else vrf.setdefault("segment_routing", {})
        )
        insert(table, m[2], m[3])
    elif line == "Stale routes during non-graceful controlled restart":
        check_new(vrf, "stale_routes_during_non_graceful_controlled_restart", line)
        vrf["stale_routes_during_non_graceful_controlled_restart"] = True
    elif line == "Enable resolution of L3->L2 address for ISIS adjacency":
        check_new(vrf, "l3_to_l2_address_resolution", line)
        vrf["l3_to_l2_address_resolution"] = True
    else:
        return fields(
            line, _GENERAL, vrf, {"sap", "queue_handle", "maximum_lsp_mtu", "vrf_id"}
        )
    return True


def _reason(line: str) -> str:
    if not line or line.startswith("VRF ID:"):
        raise ValueError(f"Missing process disable reason before {line}")
    return line


def _general(rows: list[str], process: str) -> IsisVrf:
    vrf = IsisVrf()
    section = ""
    it = iter(rows)
    for line in it:
        if line == "Area address(es) :":
            section = "areas"
            check_new(vrf, "area_addresses", line)
            vrf["area_addresses"] = []
        elif line == "Interfaces supported by IS-IS :":
            section = "interfaces"
            check_new(vrf, "interfaces", line)
            vrf["interfaces"] = []
        elif line == "Process is disabled because :":
            check_new(vrf, "state", line)
            vrf["state"] = "disabled"
            vrf["disabled_reason"] = _reason(next(it, ""))
        elif line.startswith("Process is "):
            check_new(vrf, "state", line)
            vrf["state"] = line.removeprefix("Process is ")
        elif section == "areas" and re.fullmatch(
            r"(?:[\da-fA-F]+\.)+[\da-fA-F]+|None", line
        ):
            if present(line):
                vrf["area_addresses"].append(line)
        elif section == "interfaces" and re.fullmatch(INTERFACE_NAME, line):
            vrf["interfaces"].append(canonical_interface_name(line, os=OS.CISCO_NXOS))
        elif not _settings(line, vrf, process):
            raise ValueError(f"Invalid IS-IS setting: {line}")
    return vrf


def _topology(rows: list[str]) -> IsisTopology:
    families: dict[str, Family] = {}
    for header, settings in blocks(rows, r"Address family (.+) :"):
        family = Family()
        insert(families, header[1], family)
        for line in settings:
            if not fields(line, _FAMILY, family, {"distance", "interface_count"}):
                raise ValueError(f"Invalid family detail: {line}")
    return {"address_families": families}


def _levels(vrf: IsisVrf, rows: list[str]) -> None:
    level = None
    for line in rows:
        if m := re.fullmatch(r"Level(\d+)", line):
            level = insert(vrf.setdefault("levels", {}), m[1], IsisLevel())
        elif m := re.fullmatch(r"L(\d+) Next SPF: (\S+)", line):
            if present(m[2]):
                target = vrf.setdefault("levels", {}).setdefault(m[1], {})
                check_new(target, "next_spf", line)
                target["next_spf"] = m[2]
        elif line == "Attached bits":
            level = None
        elif m := re.fullmatch(
            r"MT-(\d+) L-(\d+): Att (\d+) Spf-att (\d+) Cfg (\d+) Adv-att (\d+)", line
        ):
            topology = vrf.setdefault("topologies", {}).setdefault(m[1], {})
            bits = AttachedBits(
                att=int(m[3]), spf_att=int(m[4]), cfg=int(m[5]), adv_att=int(m[6])
            )
            insert(topology.setdefault("attached_bits", {}), m[2], bits)
        elif level is None or not authentication(line, level):
            raise ValueError(f"Invalid level detail: {line}")


def _vrf(rows: list[str], process: str) -> IsisVrf:
    end = next(
        (
            i
            for i, row in enumerate(rows)
            if re.match(r"Level\d+$|L\d+ Next SPF:|Attached bits$", row)
        ),
        len(rows),
    )
    start = next(
        (i for i, row in enumerate(rows[:end]) if row.startswith("Topology : ")), end
    )
    vrf = _general(rows[:start], process)
    if start < end:
        for header, body in blocks(rows[start:end], r"Topology : (\d+)"):
            insert(vrf.setdefault("topologies", {}), header[1], _topology(body))
    _levels(vrf, rows[end:])
    return vrf


@register(
    OS.CISCO_NXOS,
    r"show isis(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show isis [vrf <vrf>]",
)
class ShowIsisParser(BaseParser[ShowIsisResult, "ShowIsisResultWithNulls"]):
    """Parse show isis on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIsisResult:
        """Parse the CLI output."""
        processes: dict[str, IsisProcess] = {}
        for header, rows in blocks(lines(output), r"ISIS process : (\S+)"):
            ids = re.fullmatch(
                r"Instance number : (\S+) UUID: (\S+) Process ID (\S+) VRF: (\S+)",
                " ".join(rows[:4]),
            )
            if not ids:
                raise ValueError(f"Invalid IS-IS process heading: {rows[:4]}")
            process = IsisProcess(
                instance_number=ids[1], uuid=ids[2], process_id=ids[3], vrfs={}
            )
            existing = processes.setdefault(header[1], process)
            if (
                existing["instance_number"],
                existing["uuid"],
                existing["process_id"],
            ) != ids.groups()[:3]:
                raise ValueError(f"Conflicting process identifiers: {rows[:4]}")
            vrfs = existing["vrfs"]
            insert(vrfs, ids[4], _vrf(rows[4:], header[1]))
        return {"processes": processes}
