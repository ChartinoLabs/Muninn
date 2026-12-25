"""Parse IOS-XE hosted application details."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli import UNSET
from ._fields import add, blocks, cli_lines, labeled_fields, report_cells
from .show_app_hosting_detail import Application, Reservation
from .show_app_hosting_list import AppId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_app_hosting_detail_appid import (
        ShowAppHostingDetailAppidResultWithNulls,
    )

DeviceName = Annotated[str, SchemaDoc("Attached device name.")]


class AttachedDevice(TypedDict):
    """Type and alias of an attached resource."""

    type: str
    alias: NotRequired[str]


class NetworkInterface(TypedDict):
    """Network attachment and addresses."""

    mac_address: NotRequired[str]
    ipv4_address: NotRequired[str]
    ipv6_address: NotRequired[str]
    network_name: NotRequired[str]
    multicast: NotRequired[str]
    mirroring: NotRequired[str]


class Health(TypedDict):
    """Application probe results."""

    status: NotRequired[int | str]
    last_probe_error: NotRequired[str]
    last_probe_output: NotRequired[str]


class HostedApp(TypedDict):
    """Hosting state, settings, and resources for one application."""

    owner: NotRequired[str]
    state: str
    application: NotRequired[Application]
    activated_profile_name: NotRequired[str]
    resource_reservation: NotRequired[Reservation]
    platform_resource_profiles: NotRequired[list[str]]
    attached_devices: NotRequired[dict[DeviceName, AttachedDevice]]
    network_interfaces: NotRequired[dict[InterfaceName, NetworkInterface]]
    port_forwarding: NotRequired[list[str]]
    application_health_information: NotRequired[Health]


class ShowAppHostingDetailAppidResult(TypedDict):
    """Hosted applications by ID."""

    apps: dict[AppId, HostedApp]


_HEADINGS = (
    "Application",
    "Resource reservation",
    "Platform resource profiles",
    "Attached devices",
    "Network interfaces",
    "Port forwarding",
    "Application health information",
)
_EMPTY_TABLES = {
    "Platform resource profiles": (
        "Profile Name CPU(unit) CPU(percent) Memory(MB) Disk(MB)"
    ),
    "Port forwarding": "Table-entry Service Source-port Destination-port",
}


def _labels(*names: str) -> dict[str, str]:
    return {name: name.lower().replace(" ", "_") for name in names}


def _interfaces(lines: list[str]) -> dict[str, NetworkInterface]:
    entries: dict[str, NetworkInterface] = {}
    labels = _labels(
        "MAC address",
        "IPv4 address",
        "IPv6 address",
        "Network name",
        "Multicast",
        "Mirroring",
    )
    for header, body in blocks(lines, r"(?!(?:Mirroring|Multicast):)(\S+):"):
        name = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
        fields = labeled_fields(body, labels)
        if not fields:
            raise ValueError(f"Missing interface properties: {header[0]}")
        add(entries, name, cast(NetworkInterface, fields), header[0])
    return entries


def _devices(lines: list[str]) -> dict[str, AttachedDevice]:
    if not lines or " ".join(lines[0].split()) != "Type Name Alias":
        raise ValueError(f"Invalid attached devices heading: {lines[:1]}")
    entries: dict[str, AttachedDevice] = {}
    starts = [lines[0].index(label) for label in ("Type", "Name", "Alias")]
    for line in lines[1:]:
        kind, name, alias = report_cells(line, starts)
        if not name or " " in kind or " " in name:
            raise ValueError(f"Invalid attached device: {line}")
        device = AttachedDevice(type=kind)
        if alias and alias.casefold() not in UNSET:
            device["alias"] = alias
        add(entries, name, device, line)
    return entries


def _reservation(lines: list[str]) -> dict[str, object]:
    labels = {
        "Memory": "memory_mb",
        "Disk": "disk_mb",
        "CPU": "cpu_units",
        "CPU-percent": "cpu_percent",
        "VCPU": "vcpu",
    }
    units = {
        "memory_mb": "MB",
        "disk_mb": "MB",
        "cpu_units": "units",
        "cpu_percent": "%",
    }
    return labeled_fields(lines, labels, set(labels.values()), units=units)


def _section(title: str, lines: list[str]) -> object:
    if title in _EMPTY_TABLES:
        if len(lines) != 1 or " ".join(lines[0].split()) != _EMPTY_TABLES[title]:
            raise ValueError(f"Unexpected {title} table: {lines}")
        return []
    if title == "Attached devices":
        return _devices(lines)
    if title == "Network interfaces":
        return _interfaces(lines)
    if title == "Resource reservation":
        return _reservation(lines)
    if title == "Application":
        return labeled_fields(
            lines,
            _labels(
                "Type", "Name", "Version", "Description", "Author", "Path", "URL Path"
            ),
        )
    health = labeled_fields(
        lines, _labels("Status", "Last probe error", "Last probe output")
    )
    if str(health.get("status")).isdecimal():
        health["status"] = int(str(health["status"]))
    return health


def _app(lines: list[str]) -> HostedApp:
    base: list[str] = []
    sections: dict[str, list[str]] = {}
    current = base
    for line in lines:
        if SEPARATOR_DASH_RE.fullmatch(line):
            continue
        if line in _HEADINGS:
            current = []
            add(sections, line, current, line)
        elif line.partition(":")[0].strip() in {
            "Owner",
            "State",
            "Activated profile name",
        }:
            base.append(line)
        else:
            current.append(line)
    fields = labeled_fields(base, _labels("Owner", "State", "Activated profile name"))
    if "state" not in fields:
        raise ValueError(f"Missing application state: {base}")
    for title, rows in sections.items():
        fields[title.lower().replace(" ", "_")] = _section(title, rows)
    return cast(HostedApp, fields)


@register(
    OS.CISCO_IOSXE,
    r"show app-hosting detail appid (?P<appid>[^\s|]+)",
    doc_template="show app-hosting detail appid <appid>",
)
class ShowAppHostingDetailAppidParser(
    BaseParser[
        ShowAppHostingDetailAppidResult, "ShowAppHostingDetailAppidResultWithNulls"
    ]
):
    """Parse IOS-XE hosted application details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowAppHostingDetailAppidResult:
        """Keep explicitly empty tables and omit absent sections."""
        result = ShowAppHostingDetailAppidResult(apps={})
        for header, lines in blocks(cli_lines(output), r"App id\s*:\s*(\S+)"):
            add(result["apps"], header[1], _app(lines), header[0])
        if not result["apps"]:
            raise ValueError("Missing hosted applications")
        return result
