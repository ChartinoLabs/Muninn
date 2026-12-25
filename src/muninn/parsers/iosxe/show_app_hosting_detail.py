"""Parse IOS-XE 'show app-hosting detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import is_placeholder, system_lines
from .show_app_hosting_list import AppId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_app_hosting_detail import (
        ShowAppHostingDetailResultWithNulls,
    )


DeviceAlias = Annotated[str, SchemaDoc("Attached device alias.")]


class Application(TypedDict):
    """Application package properties."""

    type: NotRequired[str]
    name: NotRequired[str]
    version: NotRequired[str]
    description: NotRequired[str]
    author: NotRequired[str]
    path: NotRequired[str]
    url_path: NotRequired[str]


class Reservation(TypedDict):
    """Resources reserved for this application."""

    memory_mb: NotRequired[int]
    disk_mb: NotRequired[int]
    cpu_units: NotRequired[int]
    cpu_percent: NotRequired[int]
    vcpu: NotRequired[int]


class AttachedDevice(TypedDict):
    """Type and name of an attached device."""

    type: str
    name: str


class AppDetail(TypedDict):
    """Properties and resources for a hosted application."""

    owner: NotRequired[str]
    state: NotRequired[str]
    application: NotRequired[Application]
    activated_profile_name: NotRequired[str]
    resource_reservation: NotRequired[Reservation]
    platform_resource_profiles: NotRequired[list[str]]
    attached_devices: NotRequired[dict[DeviceAlias, AttachedDevice]]
    network_interfaces: NotRequired[list[str]]
    port_forwarding: NotRequired[list[str]]


class ShowAppHostingDetailResult(TypedDict):
    """Hosted applications keyed by app ID."""

    applications: dict[AppId, AppDetail]


_PROPERTIES = {
    "Owner": "owner",
    "State": "state",
    "Activated profile name": "activated_profile_name",
}
_RESOURCES = {
    "Memory": ("memory_mb", "MB"),
    "Disk": ("disk_mb", "MB"),
    "CPU": ("cpu_units", "units"),
    "CPU-percent": ("cpu_percent", "%"),
    "VCPU": ("vcpu", ""),
}
_TABLES = {
    "platform_resource_profiles": (
        "Profile Name CPU(unit) CPU(percent) Memory(MB) Disk(MB)"
    ),
    "attached_devices": "Type Name Alias",
    "network_interfaces": "",
    "port_forwarding": "Table-entry Service Source-port Destination-port",
}
_SECTIONS = {
    "Application": "application",
    "Resource reservation": "resource_reservation",
    "Platform resource profiles": "platform_resource_profiles",
    "Attached devices": "attached_devices",
    "Network interfaces": "network_interfaces",
    "Port forwarding": "port_forwarding",
}


def _table(line: str, section: str, entry: dict) -> None:
    if SEPARATOR_DASH_RE.fullmatch(line) or line.split() == _TABLES[section].split():
        return
    # Only the attached device table has captured rows.
    match = re.fullmatch(r"(\S+)\s+(\S+)\s+(\S+)", line)
    if section != "attached_devices" or not match or match.start(3) < 35:
        raise ValueError(f"Unexpected {section} row: {line}")
    kind, name, alias = match.groups()
    if alias in entry[section]:
        raise ValueError(f"Duplicate device: {line}")
    entry[section][alias] = AttachedDevice(type=kind, name=name)


def _reservation(line: str, label: str, value: str, values: dict) -> None:
    if label not in _RESOURCES:
        raise ValueError(f"Unknown resource: {line}")
    key, unit = _RESOURCES[label]
    number = value.removesuffix(unit).strip()
    if is_placeholder(number):
        return
    if not value.endswith(unit) or key in values or not number.isdecimal():
        raise ValueError(f"Invalid reservation: {line}")
    values[key] = int(number)


def _field(line: str, section: str, entry: dict) -> None:
    label, sep, value = line.partition(":")
    label, value = label.strip(), value.strip()
    if not sep:
        raise ValueError(f"Invalid app property: {line}")
    if section == "resource_reservation":
        _reservation(line, label, value, entry[section])
        return
    if label in _PROPERTIES:
        key = _PROPERTIES[label]
        values = entry
    elif section == "application":
        key = label.lower().replace(" ", "_")
        if key not in Application.__annotations__:
            raise ValueError(f"Unknown application property: {line}")
        values = entry[section]
    else:
        raise ValueError(f"Unknown app property: {line}")
    if key in values:
        raise ValueError(f"Duplicate property: {line}")
    if not is_placeholder(value):
        values[key] = value


def _details(lines: list[str]) -> AppDetail:
    entry: dict = {}
    section = ""
    for line in lines:
        if line in _SECTIONS:
            section = _SECTIONS[line]
            if section in entry:
                raise ValueError(f"Duplicate section: {line}")
            entry[section] = (
                [] if section in _TABLES and section != "attached_devices" else {}
            )
        elif section in _TABLES:
            _table(line, section, entry)
        else:
            _field(line, section, entry)
    if not entry:
        raise ValueError("Missing application details")
    return cast(AppDetail, entry)


@register(OS.CISCO_IOSXE, "show app-hosting detail")
class ShowAppHostingDetailParser(
    BaseParser[ShowAppHostingDetailResult, "ShowAppHostingDetailResultWithNulls"]
):
    """Parse 'show app-hosting detail' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowAppHostingDetailResult:
        """Collect each application's reported sections."""
        apps: dict[str, AppDetail] = {}
        output = "\n".join(system_lines(output, cls.command))
        blocks = re.split(r"(?m)^App id[ \t]*:[ \t]*(\S+)$", output)
        if blocks[0].strip() or not blocks[1:]:
            raise ValueError(f"Expected application ID: {blocks[0]}")
        for app_id, block in zip(blocks[1::2], blocks[2::2], strict=True):
            if app_id in apps:
                raise ValueError(f"Duplicate app ID: {app_id}")
            apps[app_id] = _details(
                [line.strip() for line in block.splitlines() if line.strip()]
            )
        return ShowAppHostingDetailResult(applications=apps)
