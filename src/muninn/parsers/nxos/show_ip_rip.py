"""Parser for 'show ip rip' and its IPv6 form on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, Literal, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

from ._rip import PROCESS, RipProcessName
from ._routing import blocks, fields, insert, interface_name, lines_of, present

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_rip import ShowIpRipResultWithNulls


Protocol = Annotated[str, SchemaDoc("Source protocol for RIP redistribution.")]


class Redistribution(TypedDict):
    """Routing policy for a redistributed protocol."""

    policy: NotRequired[str]


class RipProcess(TypedDict, total=False):
    """RIP configuration, state, interfaces, and routing policies."""

    port: int
    multicast_group: str
    admin_distance: int
    update_interval_seconds: int
    expire_seconds: int
    garbage_collection_seconds: int
    default_metric: int
    max_paths: int
    state: str
    ipv4_interfaces: list[str]
    ipv6_interfaces: list[str]
    redistributing: dict[Protocol, Redistribution]


class VrfEntry(TypedDict):
    """RIP processes in this VRF."""

    processes: dict[RipProcessName, RipProcess]


_GLOBAL = (
    r"RIP Isolate Mode: (?P<isolate_mode>.+)",
    r"MMODE: (?P<mmode>.+)",
)
_PROCESS = (
    r"RIP port (?P<port>\S+), multicast-group "
    rf"(?P<multicast_group>{IPV4_ADDRESS}|[a-fA-F0-9]*:[a-fA-F0-9:]+)",
    r"Admin-distance: (?P<admin_distance>\S+)",
    r"Updates every (?P<update_interval_seconds>\S+) sec, expire in "
    r"(?P<expire_seconds>\S+) sec",
    r"Collect garbage in (?P<garbage_collection_seconds>\S+) sec",
    r"Default-metric: (?P<default_metric>\S+)",
    r"Max-paths: (?P<max_paths>\S+)",
    r"Default-originate:",
    r"Process is (?P<state>.+)",
)
_INTERFACES: dict[str, Literal["ipv4_interfaces", "ipv6_interfaces"]] = {
    "Interfaces supported by ipv4 RIP :": "ipv4_interfaces",
    "Interfaces supported by ipv6 RIP :": "ipv6_interfaces",
}
_REDISTRIBUTING = "Redistributing :"


def _process(lines: list[str]) -> RipProcess:
    rows = []
    entry: RipProcess = {}
    section = None
    interfaces: list[str] = []
    for line in lines:
        if line in _INTERFACES:
            if _INTERFACES[line] in entry:
                raise ValueError(f"Duplicate RIP section: {line}")
            interfaces = []
            entry[_INTERFACES[line]] = interfaces
            section = line
        elif line == _REDISTRIBUTING and "redistributing" not in entry:
            entry["redistributing"] = {}
            section = line
        elif section is None:
            rows.append(line)
        elif section in _INTERFACES and re.fullmatch(INTERFACE_NAME, line):
            interfaces.append(interface_name(line))
        elif section == _REDISTRIBUTING and (
            match := re.fullmatch(r"(\S+)\s+policy (\S+|(?i:not set))", line)
        ):
            policy: Redistribution = {"policy": match[2]} if present(match[2]) else {}
            insert(entry["redistributing"], match[1], policy, line)
        else:
            raise ValueError(f"Unrecognized RIP process row: {line}")
    settings = fields(
        rows,
        _PROCESS,
        port=int,
        admin_distance=int,
        update_interval_seconds=int,
        expire_seconds=int,
        garbage_collection_seconds=int,
        default_metric=int,
        max_paths=int,
    )
    return {**settings, **entry}


class ShowIpRipResult(TypedDict):
    """Schema for 'show ip rip' and its IPv6 form output."""

    isolate_mode: NotRequired[str]
    mmode: NotRequired[str]
    vrfs: dict[VrfName, VrfEntry]


@register(
    OS.CISCO_NXOS,
    r"show ipv6 rip(?: vrf (?P<vrf>[^|\s]+))?",
    doc_template="show ipv6 rip [vrf <vrf>]",
)
@register(
    OS.CISCO_NXOS,
    r"show ip rip(?: vrf (?P<vrf>[^|\s]+))?",
    doc_template="show ip rip [vrf <vrf>]",
)
class ShowIpRipParser(BaseParser[ShowIpRipResult, "ShowIpRipResultWithNulls"]):
    """Parse 'show ip rip' and its IPv6 form on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.RIP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpRipResult:
        """Group the CLI output by VRF and process."""
        vrfs: dict[str, VrfEntry] = {}
        lines = lines_of(output)
        start = next(
            (i for i, line in enumerate(lines) if PROCESS.fullmatch(line)), len(lines)
        )
        settings = fields(lines[:start], _GLOBAL)
        for header, body in blocks(lines[start:], PROCESS):
            processes = vrfs.setdefault(header[2], {"processes": {}})["processes"]
            insert(processes, header[1], _process(body), header[0])
        return {"vrfs": vrfs, **settings}
