"""Parse IOS-XE show platform authentication sbinfo interface <interface> output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import (
    INTERFACE_ARGUMENT,
    INTERFACE_NAME_RE,
    MAC_ADDRESS,
    SEPARATOR_DASH_SPACE_RE,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli import NUMBER, command_body
from ._fields import CELL, add, cli_lines, is_placeholder, read_fields, sparse_row

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_authentication_sbinfo_interface import (
        ShowPlatformAuthenticationSbinfoInterfaceResultWithNulls,
    )


DomainName = Annotated[str, SchemaDoc("Authentication domain name.")]
ClientMac = Annotated[str, SchemaDoc("Client MAC address.")]


class Domain(TypedDict, total=False):
    """Authentication state for one domain."""

    status: str
    oper_allow: bool | str
    notify: bool | str
    authorized: bool | str


class Client(TypedDict, total=False):
    """Client handles and port state."""

    vlan: int
    client_handle: str
    port_open: str
    flags: str


class Vlan(TypedDict, total=False):
    """VLAN counts and VP state."""

    user_count: int
    fwd_count: int
    client_count: int
    vp_state: str
    flags: str


class Port(TypedDict, total=False):
    """Client and VLAN tables for one interface."""

    clients: dict[ClientMac, dict[DomainName, Client]]
    vlans: dict[VlanId, dict[DomainName, Vlan]]


class ShowPlatformAuthenticationSbinfoInterfaceResult(TypedDict, total=False):
    """Authentication subblock and interface tables."""

    sb_access_vlan: int
    sb_voice_vlan: int
    conf_access_vlan: int
    conf_voice_vlan: int
    oper_access_vlan: int
    oper_voice_vlan: int
    default_host_access: int
    auth_in_vp: bool | str
    client_count: int
    vlan_count: int
    port_control_auto_enabled: bool | str
    cdp_bypass_enabled: bool | str
    port_mode: str
    control_direction: str
    flags: str
    domains: dict[DomainName, Domain]
    interfaces: dict[InterfaceName, Port]


_INTEGERS = {
    "SB Access Vlan",
    "SB Voice Vlan",
    "Conf Access Vlan",
    "Conf Voice Vlan",
    "Oper Access Vlan",
    "Oper Voice Vlan",
    "Default Host Access",
    "Client Count",
    "Vlan Count",
}
_STATES = {"Auth In VP", "Port-Control Auto Enabled", "CDP Bypass Enabled"}
_LABELS = {
    label: label.lower().replace("-", "_").replace(" ", "_")
    for label in _INTEGERS | _STATES | {"Port Mode", "Control Direction", "Flags"}
}
_DOMAIN_FIELDS = {
    "Oper Allow": "oper_allow",
    "Notify": "notify",
    "Authorized": "authorized",
}
_CLIENT = re.compile(
    rf"(\S+)\s+({MAC_ADDRESS})\s+(\S+)\s+({NUMBER})\s+({CELL})\s+({CELL})(?:\s+(.+))?"
)
_VLAN = re.compile(
    rf"(\S+)\s+(\d+)\s+(\S+)\s+({NUMBER})\s+({NUMBER})\s+({NUMBER})\s+({CELL})(?:\s+(.+))?"
)
_HEADINGS = {
    "Interface MAC Domain Vlan Client Port Flags": "clients",
    "Interface Vlan Domain User Fwd Client VP Flags": "vlans",
}


def _state(value: str) -> bool | str:
    return {"true": True, "false": False}.get(value.lower(), value)


def _domains(lines: list[str]) -> dict[str, Domain]:
    label, _, names = lines[0].partition(":")
    if label.strip() != "Domain Info" or not names.strip():
        raise ValueError(f"Invalid domain heading: {lines[0]}")
    domains: dict[str, Domain] = {}
    for name in names.split():
        add(domains, name, Domain(), lines[0])
    for line in lines[1:]:
        label, sep, values = line.partition(":")
        key = _DOMAIN_FIELDS.get(label.strip()) if sep else "status"
        cells = re.findall(CELL, values if sep else line)
        if len(cells) == 1 and len(domains) == 2:
            # The first domain starts below DATA, the second below VOICE.
            column = line.index(cells[0], len(label) + 1 if sep else 0)
            if column < lines[0].index(names.split()[0]):
                raise ValueError(f"Invalid domain row: {line}")
            cells.insert(0 if column >= lines[0].index(names.split()[1]) else 1, "-")
        if not key or len(cells) != len(domains):
            raise ValueError(f"Invalid domain row: {line}")
        for domain, value in zip(domains.values(), cells, strict=True):
            if not is_placeholder(value):
                add(cast(dict, domain), key, _state(value) if sep else value, line)
    return domains


def _summary(lines: list[str]) -> ShowPlatformAuthenticationSbinfoInterfaceResult:
    domains = None
    start = next(
        (i for i, line in enumerate(lines) if line.lstrip().startswith("Domain Info")),
        None,
    )
    if start is not None:
        end = next(
            (
                i
                for i in range(start + 1, len(lines))
                if lines[i].lstrip().startswith("Flags")
            ),
            len(lines),
        )
        domains = _domains(lines[start:end])
        lines = lines[:start] + lines[end:]
    fields = read_fields(lines, _LABELS, {_LABELS[k] for k in _INTEGERS}, strict=True)
    for label in _STATES:
        key = _LABELS[label]
        if key in fields:
            fields[key] = _state(str(fields[key]))
    result = cast(ShowPlatformAuthenticationSbinfoInterfaceResult, fields)
    if domains:
        result["domains"] = domains
    return result


def _table_row(ports: dict[str, Port], table: str, line: str) -> None:
    pattern = _CLIENT if table == "clients" else _VLAN
    # Relative to the MAC or VLAN column, even if the interface overflows.
    interface, _, tail = line.partition(" ")
    gaps = (15, 25, 31, 43, 51) if table == "clients" else (5, 14, 20, 26, 33, 40)
    tail = sparse_row(tail.lstrip(), gaps)
    match = pattern.fullmatch(f"{interface} {tail}")
    if not match or is_placeholder(match[3]):
        raise ValueError(f"Invalid authentication row: {line}")
    interface, key, domain, *cells = match.groups()
    port = ports.setdefault(
        canonical_interface_name(interface, os=OS.CISCO_IOSXE), Port()
    )
    if table == "clients":
        names = ("vlan", "client_handle", "port_open", "flags")
    else:
        names = ("user_count", "fwd_count", "client_count", "vp_state", "flags")
    entry = {
        name: int(value) if name.endswith("_count") or name == "vlan" else value
        for name, value in zip(names, cells, strict=True)
        if value and not is_placeholder(value)
    }
    if table == "clients":
        add(
            port.setdefault("clients", {}).setdefault(key, {}),
            domain,
            cast(Client, entry),
            line,
        )
    else:
        add(
            port.setdefault("vlans", {}).setdefault(key, {}),
            domain,
            cast(Vlan, entry),
            line,
        )


def _rows(body: str) -> list[str]:
    lines = cli_lines(body, aligned=True)
    rows: list[str] = []
    for line in lines:
        if rows and INTERFACE_NAME_RE.fullmatch(rows[-1].strip()):
            rows[-1] += " " + line.strip()
        else:
            rows.append(line)
    return rows


@register(
    OS.CISCO_IOSXE,
    "show platform authentication sbinfo interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show platform authentication sbinfo interface <interface>",
)
class ShowPlatformAuthenticationSbinfoInterfaceParser(
    BaseParser[
        ShowPlatformAuthenticationSbinfoInterfaceResult,
        "ShowPlatformAuthenticationSbinfoInterfaceResultWithNulls",
    ]
):
    """Parse show platform authentication sbinfo interface <interface>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.AAA}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformAuthenticationSbinfoInterfaceResult:
        """Extract the reported values."""
        body = command_body(
            output,
            rf"sh(?:ow)? platform authentication sbinfo interface {INTERFACE_ARGUMENT}",
        )
        summary: list[str] = []
        ports: dict[str, Port] = {}
        table = None
        for line in _rows(body):
            heading = " ".join(line.split())
            if heading in _HEADINGS:
                table = _HEADINGS[heading]
            elif table is None:
                summary.append(line)
            elif heading in {
                "Address Handle Open",
                "Count Count Count State",
            } or SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            else:
                _table_row(ports, table, line.strip())
        result = _summary(summary)
        if ports:
            result["interfaces"] = ports
        if not result:
            raise ValueError("Missing authentication information")
        return result
