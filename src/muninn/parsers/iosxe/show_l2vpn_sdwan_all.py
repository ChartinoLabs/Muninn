"""Parse IOS-XE 'show l2vpn sdwan all' output."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import cells
from muninn.parsers.iosxe._l2vpn import VcId, interface
from muninn.parsers.iosxe._mpls import NUMBER, PLACEHOLDER, has_value
from muninn.parsers.iosxe._sdwan import Color, insert, read_columns, read_row, read_rows
from muninn.patterns import INTERFACE_NAME, SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_sdwan_all import ShowL2vpnSdwanAllResultWithNulls


InstanceId = Annotated[str, SchemaDoc("L2VPN SD-WAN instance ID.")]
SiteId = Annotated[str, SchemaDoc("Remote site ID.")]
SystemIp = Annotated[str, SchemaDoc("Remote system IP address.")]


class Transport(TypedDict):
    """One transport color at a remote system."""

    status: NotRequired[str]
    up_down: NotRequired[str]
    encapsulation: NotRequired[str]
    label: NotRequired[int]
    df: NotRequired[str]


class Pseudoport(TypedDict):
    """Local service instance on an attachment interface."""

    service_instance: NotRequired[int]


class VirtualCircuit(TypedDict):
    """Bridge domain, local attachments, and remote transports."""

    bridge_domain: NotRequired[int]
    status: NotRequired[str]
    local_l2vpn_status: NotRequired[str]
    local_pseudoports: NotRequired[dict[InterfaceName, Pseudoport]]
    remote_sites: NotRequired[dict[SiteId, dict[SystemIp, dict[Color, Transport]]]]


class Instance(TypedDict):
    """VPN settings and virtual circuits of an SD-WAN instance."""

    vpn_type: NotRequired[str]
    ip_local_learning: NotRequired[str]
    flooding_suppression: NotRequired[str]
    virtual_circuits: NotRequired[dict[VcId, VirtualCircuit]]


class ShowL2vpnSdwanAllResult(TypedDict):
    """L2VPN SD-WAN instances by ID."""

    instances: dict[InstanceId, Instance]


_SITE_HEADER = r"System IP\s+status\s+up/down\s+color\s+encap\s+label\s+DF"
_TRANSPORT = {
    "system_ip": "ip",
    "status": "text",
    "up_down": "token",
    "color": "token",
    "encapsulation": "token",
    "label": "number",
    "df": "token",
}
_SETTINGS = {
    "VPN Type": "vpn_type",
    "IP Local-learning": "ip_local_learning",
    "Flooding Suppression": "flooding_suppression",
}
_CIRCUIT = rf"VC_ID:\s*(\d+)\s+Bridge-domain:\s*{NUMBER}(?:\s+(.+))?"
_PORT = (
    rf"Local Pseudoports:\s*(?:({INTERFACE_NAME})"
    rf"(?:\s+service instance\s+{NUMBER})?|{PLACEHOLDER})"
)


def _transport(rows: deque[str], starts: list[int]) -> tuple[str, dict[str, object]]:
    line = rows.popleft()
    encap = starts[4]
    if rows and len(line) >= encap - 1 and len(line.split()) == 4:
        # A long color can push the last three columns onto the next line.
        if re.fullmatch(rf"\S+\s+{NUMBER}(?:\s+\S+)?", rows[0]):
            line += " " + rows.popleft()
    tokens = list(re.finditer(r"(?i:not set)(?=\s|$)|\S+", line))
    # A multiword status can mask a missing cell even with seven tokens.
    if len(tokens) == len(_TRANSPORT) and not (
        tokens[2].start() < starts[2] <= tokens[3].start()
    ):
        values = [token[0] for token in tokens]
    else:
        # A full-width color may touch the encapsulation in the next column.
        if re.fullmatch(r"\S\S", line[encap - 1 : encap + 1]) and re.match(
            rf"{NUMBER}(?:\s|$)", line[starts[5] :]
        ):
            line = line[:encap] + " " + line[encap:]
        values = [value or "-" for value in cells(line, starts)]
    return line, read_columns(line, values, _TRANSPORT)


def _site(rows: deque[str]) -> dict[str, dict[str, Transport]]:
    heading = read_row(rows, _SITE_HEADER)[0]
    starts = [
        heading.index(name)
        for name in ("System", "status", "up/down", "color", "encap", "label", "DF")
    ]
    systems: dict[str, dict[str, Transport]] = {}
    while rows and not rows[0].startswith(("Remote Site:", "VC_ID:", "---")):
        line, fields = _transport(rows, starts)
        system = fields.pop("system_ip", None)
        color = fields.pop("color", None)
        if not isinstance(system, str) or not isinstance(color, str):
            raise ValueError(f"Invalid SD-WAN transport: {line}")
        insert(systems.setdefault(system, {}), color, cast(Transport, fields), line)
    return systems


def _pseudoport(rows: deque[str], circuit: VirtualCircuit) -> None:
    if len(rows) > 1 and rows[1].startswith("service instance "):
        first = rows.popleft()
        rows[0] = first + " " + rows[0]
    row = read_row(rows, _PORT)
    if row[1]:
        port = Pseudoport()
        if row[2]:
            port["service_instance"] = int(row[2])
        insert(
            circuit.setdefault("local_pseudoports", {}), interface(row[1]), port, row[0]
        )


def _circuit(rows: deque[str], header: re.Match[str]) -> VirtualCircuit:
    circuit = VirtualCircuit()
    if header[2]:
        circuit["bridge_domain"] = int(header[2])
    if header[3] and has_value(header[3]):
        circuit["status"] = header[3]
    if rows and rows[0].startswith("Local l2vpn status:"):
        status = read_row(rows, r"Local l2vpn status:\s*(.+)")[1]
        if has_value(status):
            circuit["local_l2vpn_status"] = status
    while rows and rows[0].startswith("Local Pseudoports:"):
        _pseudoport(rows, circuit)
    while rows and rows[0].startswith("Remote Site:"):
        site = read_row(rows, r"Remote Site:\s*(\d+)")
        insert(circuit.setdefault("remote_sites", {}), site[1], _site(rows), site[0])
    return circuit


def _instance(rows: deque[str]) -> Instance:
    settings: dict[str, str] = {}
    while rows and not rows[0].startswith(("VC_ID:", "---")):
        line = rows.popleft()
        label, sep, value = line.partition(":")
        if not sep or label.strip() not in _SETTINGS:
            raise ValueError(f"Invalid SD-WAN setting: {line}")
        insert(settings, _SETTINGS[label.strip()], value.strip(), line)
    entry = cast(Instance, {k: v for k, v in settings.items() if has_value(v)})
    while rows and rows[0].startswith("VC_ID:"):
        vc = read_row(rows, _CIRCUIT)
        insert(
            entry.setdefault("virtual_circuits", {}), vc[1], _circuit(rows, vc), vc[0]
        )
    if not entry:
        raise ValueError("Missing SD-WAN instance details")
    return entry


@register(OS.CISCO_IOSXE, "show l2vpn sdwan all")
class ShowL2vpnSdwanAllParser(
    BaseParser[ShowL2vpnSdwanAllResult, "ShowL2vpnSdwanAllResultWithNulls"]
):
    """Parse point-to-point and multipoint L2VPN SD-WAN instances."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnSdwanAllResult:
        """Group virtual circuits under their printed instance IDs."""
        rows = read_rows(output, "l2vpn sdwan all")
        instances: dict[str, Instance] = {}
        while rows:
            header = read_row(rows, r"L2VPN sdwan Instance\s*:\s*(\d+)")
            insert(instances, header[1], _instance(rows), header[0])
            if rows:
                read_row(rows, SEPARATOR_DASH)
        if not instances:
            raise ValueError("No L2VPN SD-WAN instances")
        return {"instances": instances}
