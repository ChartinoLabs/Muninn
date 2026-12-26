"""Parse 'show consistency-checker service-acceleration' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId, VrfName
from muninn.tags import ParserTag

from ._routing import insert, interface_name, row_fields
from ._tables import blocks, lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_consistency_checker_service_acceleration import (
        ShowConsistencyCheckerServiceAccelerationResultWithNulls,
    )


SectionName = Annotated[str, SchemaDoc("Printed consistency check section heading.")]


class Check(TypedDict):
    """One diagnostic with its result and any reported states, counts, or policy."""

    status: str
    message: str
    admin_state: NotRequired[str]
    operational_state: NotRequired[str]
    affinity_type: NotRequired[str]
    module_affinity: NotRequired[int]
    configured: NotRequired[str]
    programmed: NotRequired[str]
    interface: NotRequired[str]
    redirect_interface: NotRequired[str]
    redirect_rules: NotRequired[int]
    interface_count: NotRequired[int]
    pass_number: NotRequired[int]
    policy: NotRequired[str]
    acl: NotRequired[str]
    access_map: NotRequired[str]
    vlan_filter: NotRequired[str]


class Checks(TypedDict):
    """Checks in CLI order within each section."""

    configured: bool
    sections: dict[SectionName, list[Check]]


class ShowConsistencyCheckerServiceAccelerationResult(TypedDict, total=False):
    """Consistency reports grouped by the VRF or VLAN actually checked."""

    vrfs: dict[VrfName, Checks]
    vlans: dict[VlanId, Checks]


_TARGET = r"(VRF|VLAN) '([^']+)' is configured in Service-acceleration"
_SECTION = r"[A-Z -]+ CONSISTENCY"
_MESSAGES = (
    r"Firewall admin state is (?P<admin_state>.+)\.",
    r".+ is configured with (?P<affinity_type>.+) module affinity "
    r"\((?P<module_affinity>\S+)\)",
    r"Module affinity matches for .+ - Configured: "
    r"(?P<configured>\S+), Programmed: (?P<programmed>\S+)",
    r".+ operational state '(?P<operational_state>[^']+)' is "
    r"consistent with admin state '(?P<admin_state>[^']+)'",
    r"Interface (?P<interface>\S+) state check .+",
    r"Pass-(?P<pass_number>[^\s(]+) ACLs in VRF \S+ have consistent "
    r"redirect ports: (?P<redirect_interface>\S+)",
    r"ACL: (?:Interface (?P<interface>\S+)|Vlan \d+) has "
    r"(?P<redirect_rules>\S+) redirect rule\(s\)(?: for VRF \S+)?",
    r"ACL: policy: (?P<policy>.+) Pass-(?P<pass_number>[^\s(]+)\((?P<acl>[^)]+)\) "
    r"on (?:interface (?P<interface>\S+)|vlan \d+)(?: in VRF \S+)? "
    r"has valid Redirect interface (?P<redirect_interface>\S+) in HW",
    r"ACL: Found Pass-(?P<pass_number>[^\s(]+) redirect rules on "
    r"(?P<interface_count>\S+) interface\(s\) for VRF \S+",
    r"All data-plane interfaces for vrf \S+ are present in .+ interfaces (?:of|for) "
    r"Pass-(?P<pass_number>[^\s(]+) ACL '(?P<acl>[^']+)'",
    r"VLAN (?:access map '(?P<access_map>[^']+)'|filter '(?P<vlan_filter>[^']+)') "
    r"matches policy '(?P<policy>[^']+)' for VLAN '\d+'",
    r"ACL: L2 Pass (?P<pass_number>[^\s(]+) ACL \((?P<interface>[^)]+)\) "
    r"has (?P<redirect_rules>\S+) redirect rule\(s\)",
)


def _check(row: str) -> Check:
    status, sep, message = row.partition(": ")
    if not sep or not message or " " in status or not status:
        raise ValueError(f"Invalid consistency check: {row}")
    result = Check(status=status, message=message)
    for pattern in _MESSAGES:
        if match := re.fullmatch(pattern, message):
            details = row_fields(
                match,
                interface=interface_name,
                redirect_interface=interface_name,
                pass_number=int,
                module_affinity=int,
                redirect_rules=int,
                interface_count=int,
            )
            return {**result, **details}
    return result


def _checks(kind: str, name: str, rows: list[str]) -> Checks:
    if (
        not rows
        or rows[0]
        != f"Executing Service-acceleration consistency check for {kind} '{name}'"
    ):
        raise ValueError(f"Invalid check request for {name}: {rows[:1]}")
    sections: dict[str, list[Check]] = {}
    for heading, body in blocks(rows[1:], _SECTION):
        insert(sections, heading[0], [_check(row) for row in body], heading[0])
    return {"configured": True, "sections": sections}


@register(
    OS.CISCO_NXOS,
    r"show consistency-checker service-acceleration vrf (?P<vrf>[^\s|]+)",
    doc_template="show consistency-checker service-acceleration vrf <vrf>",
)
@register(
    OS.CISCO_NXOS,
    r"show consistency-checker service-acceleration vlan (?P<vlan>\d+(?:-\d+)?)",
    doc_template="show consistency-checker service-acceleration vlan <vlan>",
)
class ShowConsistencyCheckerServiceAccelerationParser(
    BaseParser[
        ShowConsistencyCheckerServiceAccelerationResult,
        "ShowConsistencyCheckerServiceAccelerationResultWithNulls",
    ]
):
    """Parse 'show consistency-checker service-acceleration' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.SECURITY, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowConsistencyCheckerServiceAccelerationResult:
        """Parse the CLI output."""
        rows = [row for row in lines(output) if not re.fullmatch(r"={3,}|\*{3,}", row)]
        if not rows or not (
            request := re.fullmatch(
                r"PROCESSING (VRF|VLAN) CONSISTENCY CHECK REQUEST", rows[0]
            )
        ):
            raise ValueError(f"Invalid consistency request: {rows[:1]}")
        reports: dict[str, Checks] = {}
        for header, body in blocks(rows[1:], _TARGET):
            if header[1] != request[1]:
                raise ValueError(f"Unexpected check target: {header[0]}")
            insert(reports, header[2], _checks(header[1], header[2], body), header[0])
        if request[1] == "VRF":
            return {"vrfs": reports}
        return {"vlans": reports}
