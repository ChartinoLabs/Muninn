"""Parse NX-OS NBM bandwidth and recovery settings."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._routing import fields
from muninn.parsers.nxos._tables import blocks
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_system_internal_nbm_info_shm_table_context import (
        ShowSystemInternalNbmInfoShmTableContextResultWithNulls,
    )


class Context(TypedDict, total=False):
    """Shared memory context and bandwidth settings."""

    context_id: int
    context_name: str
    default_flow_bw_kbps: int
    default_policer: str
    unicast_fabric_bandwidth_percent: int
    mode: str
    num_asm_group_range: int
    res_bw_rx_only: str
    impact_low_priority_flows: str
    immediate_bw_recovery: str


class ShowSystemInternalNbmInfoShmTableContextResult(TypedDict):
    """NBM contexts by VRF."""

    vrfs: dict[VrfName, Context]


_HEADER = r"NBM SHM context information for VRF '([^']+)'"
_FIELDS = (
    r"Context ID\s*:\s*(?P<context_id>\S+)\s+Context Name\s*:\s*(?P<context_name>.+)",
    r"Default Flow BW \(Kbps\)\s*:\s*(?P<default_flow_bw_kbps>\S+)"
    r"\s+Default Policer\s*:\s*(?P<default_policer>.+)",
    r"Unicast Fabric bandwidth \(percentage\)\s*:\s*"
    r"(?P<unicast_fabric_bandwidth_percent>\S+)"
    r"\s+Mode\s*:\s*(?P<mode>.+)",
    r"NUM ASM group range\s*:\s*(?P<num_asm_group_range>\S+)"
    r"\s+ResBwRxOnly\s*:\s*(?P<res_bw_rx_only>.+)",
    r"Impact Low Priority Flows\s*:\s*(?P<impact_low_priority_flows>.+?)"
    r"\s+Immediate BW Recovery\s*:\s*(?P<immediate_bw_recovery>.+)",
)


@register(OS.CISCO_NXOS, "show system internal nbm info shm table context")
class ShowSystemInternalNbmInfoShmTableContextParser(
    BaseParser[
        ShowSystemInternalNbmInfoShmTableContextResult,
        "ShowSystemInternalNbmInfoShmTableContextResultWithNulls",
    ]
):
    """Parse NBM bandwidth and recovery settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSystemInternalNbmInfoShmTableContextResult:
        """Parse the CLI output."""
        rows = lines(output, "show system internal nbm info shm table context")
        vrfs: dict[str, Context] = {}
        for header, body in blocks(rows, _HEADER):
            entry = cast(
                Context,
                fields(
                    body,
                    _FIELDS,
                    context_id=int,
                    default_flow_bw_kbps=int,
                    unicast_fabric_bandwidth_percent=int,
                    num_asm_group_range=int,
                ),
            )
            if not entry:
                raise ValueError(f"Missing context: {header[0]}")
            insert(vrfs, header[1], entry, header[0])
        return {"vrfs": vrfs}
