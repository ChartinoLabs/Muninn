"""Parse 'show service-acceleration status details' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId, VrfName
from muninn.tags import ParserTag

from ._cli import named_rows, text_cells
from ._routing import MISSING, fields, insert, interface_name, present
from ._tables import blocks, check_new, raw_lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_service_acceleration_status import (
        ShowServiceAccelerationStatusResultWithNulls,
    )


ServiceName = Annotated[str, SchemaDoc("Accelerated service name.")]


class Affinity(TypedDict, total=False):
    """State and DPU affinity for a VRF or VLAN."""

    operational_state: str
    affinity_dpu: str


class ShowServiceAccelerationStatusResult(TypedDict, total=False):
    """Service system, agent health, and optional affinity tables."""

    service_system: str
    source_interface: str
    source_address: str
    dpu_load_balance_mode: str
    agent_status: str
    agent_health_status: str
    controller_connection_status: str
    agent_ha_status: str
    services: dict[ServiceName, str]
    vrfs: dict[VrfName, Affinity]
    vlans: dict[VlanId, Affinity]


_FIELDS = (
    r"Service System: (?P<service_system>.+)",
    rf"Source Interface: (?P<source_interface>{INTERFACE_NAME}|{MISSING}) "
    rf"\((?P<source_address>{IPV4_ADDRESS}|{MISSING})\)",
    r"DPU Load-balance Mode: (?P<dpu_load_balance_mode>.+)",
    r"Agent Status: (?P<agent_status>.+)",
    r"Agent Health Status: (?P<agent_health_status>.+)",
    r"Controller Connection Status: (?P<controller_connection_status>.+)",
    r"Agent HA Status: (?P<agent_ha_status>.+)",
)
_SECTION = r"\s*(?:Services:|(VRF|VLAN)\s+Operational State\s+Affinity\(DPU\))"


def _affinities(rows: list[str], header: re.Match[str]) -> dict[str, Affinity]:
    table: dict[str, Affinity] = {}
    heading = header[0].strip()
    offsets = (heading.index("Operational"), heading.index("Affinity"))
    for name, row, skip in named_rows(rows, *offsets):
        state, dpu = text_cells(row, offsets, skip)
        if header[1] == "VLAN" and not name.isdecimal():
            raise ValueError(f"Invalid affinity row: {row}")
        entry: Affinity = {}
        if present(state):
            entry["operational_state"] = state
        if present(dpu):
            entry["affinity_dpu"] = dpu
        insert(table, name, entry, row)
    return table


def _services(rows: list[str]) -> dict[str, str]:
    services: dict[str, str] = {}
    for row in rows:
        if not (match := re.fullmatch(r"([^:]+): (.+)", row)):
            raise ValueError(f"Invalid service: {row}")
        if present(match[2]):
            insert(services, match[1], match[2], row)
    return services


@register(OS.CISCO_NXOS, "show service-acceleration status details")
class ShowServiceAccelerationStatusParser(
    BaseParser[
        ShowServiceAccelerationStatusResult,
        "ShowServiceAccelerationStatusResultWithNulls",
    ]
):
    """Parse 'show service-acceleration status details' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowServiceAccelerationStatusResult:
        """Parse the CLI output."""
        rows = raw_lines(output)
        start = next(
            (i for i, row in enumerate(rows) if re.fullmatch(_SECTION, row)), len(rows)
        )
        result = cast(
            ShowServiceAccelerationStatusResult,
            fields(
                [r.strip() for r in rows[:start]],
                _FIELDS,
                source_interface=interface_name,
            ),
        )
        if not result:
            raise ValueError("Missing service system status")
        if start < len(rows):
            for header, body in blocks(rows[start:], _SECTION):
                if header[1] == "VRF":
                    check_new(result, "vrfs", header[0])
                    result["vrfs"] = _affinities(body, header)
                elif header[1] == "VLAN":
                    check_new(result, "vlans", header[0])
                    result["vlans"] = _affinities(body, header)
                else:
                    check_new(result, "services", header[0])
                    result["services"] = _services([r.strip() for r in body])
        return result
