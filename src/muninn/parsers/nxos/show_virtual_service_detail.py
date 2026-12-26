"""Parse 'show virtual-service detail' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import aligned_cells, insert, placeholder
from ._fabric import Field, read_fields
from ._routing import fields
from ._tables import blocks, check_new, raw_lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_virtual_service_detail import (
        ShowVirtualServiceDetailResultWithNulls,
    )


ServiceName = Annotated[str, SchemaDoc("Virtual service name.")]


class Application(TypedDict, total=False):
    """Application packaged in a virtual service."""

    name: str
    installed_version: str
    description: str


class Signing(TypedDict, total=False):
    """Package signature information."""

    key_type: str
    method: str


class Licensing(TypedDict, total=False):
    """Package license information when reported."""

    name: str
    version: str


class Package(TypedDict, total=False):
    """Package metadata when available."""

    name: str
    path: str
    application: Application
    signing: Signing
    licensing: Licensing


class Reservation(TypedDict, total=False):
    """Resource reservation for one service."""

    disk_mb: int
    memory_mb: int
    system_cpu_percent: int


class Attachment(TypedDict):
    """An attached peripheral may have neither a name nor an alias."""

    type: str
    name: NotRequired[str]
    alias: NotRequired[str]


class Service(TypedDict, total=False):
    """State and optional sections for one virtual service."""

    state: str
    package_information: Package
    resource_reservation: Reservation
    attached_devices: list[Attachment]


class ShowVirtualServiceDetailResult(TypedDict):
    """Services keyed by name."""

    virtual_services: dict[ServiceName, Service]


_SECTIONS = r"\s*(Package information|Resource reservation|Attached devices)"
_PACKAGE_FIELDS: dict[str, dict[str, Field]] = {
    "Package information": {"Name": ("name", str), "Path": ("path", str)},
    "Application": {
        "Name": ("name", str),
        "Installed version": ("installed_version", str),
        "Description": ("description", str),
    },
    "Signing": {"Key type": ("key_type", str), "Method": ("method", str)},
    "Licensing": {"Name": ("name", str), "Version": ("version", str)},
}
_RESERVATION = (
    r"Disk\s*:\s*(?P<disk_mb>\S+) MB",
    r"Memory\s*:\s*(?P<memory_mb>\S+) MB",
    r"CPU\s*:\s*(?P<system_cpu_percent>\S+)% system CPU",
)


def _package(rows: list[str]) -> Package:
    package: dict[str, object] = {}
    for label, body in blocks(rows, "|".join(_PACKAGE_FIELDS)):
        data = read_fields(body, _PACKAGE_FIELDS[label[0]])
        if label[0] == "Package information":
            if data.get("path") == "Not Available":
                del data["path"]
            package.update(data)
        elif data:
            insert(package, label[0].lower(), data, label[0])
    return cast(Package, package)


def _attachments(rows: list[str]) -> list[Attachment]:
    if not rows or rows[0].split() != ["Type", "Name", "Alias"]:
        raise ValueError(f"Invalid attachment headings: {rows[:1]}")
    offsets = tuple(rows[0].index(key) for key in ("Type", "Name", "Alias"))
    result: list[Attachment] = []
    for row in rows[1:]:
        if re.fullmatch(r"\s*-{3,}", row):
            continue
        if len(row) - len(row.lstrip()) != offsets[0]:
            raise ValueError(f"Invalid attachment: {row}")
        kind, name, alias = aligned_cells(row, offsets)
        if not kind or (
            name and row.index(name, offsets[0] + len(kind)) < offsets[1] - 1
        ):
            raise ValueError(f"Invalid attachment: {row}")
        entry = Attachment(type=kind)
        if not placeholder(name):
            entry["name"] = name
        if not placeholder(alias):
            entry["alias"] = alias
        result.append(entry)
    return result


def _service(rows: list[str]) -> Service:
    start = next(
        (i for i, row in enumerate(rows) if re.fullmatch(_SECTIONS, row)), len(rows)
    )
    service = cast(Service, read_fields(rows[:start], {"State": ("state", str)}))
    if start == len(rows):
        return service
    for header, body in blocks(rows[start:], _SECTIONS):
        if header[1] != "Attached devices":
            body = [row.strip() for row in body]
        key = header[1].lower().replace(" ", "_")
        check_new(service, key, header[0])
        if key == "package_information":
            package = _package([header[1], *body])
            if package:
                service["package_information"] = package
        elif key == "resource_reservation":
            data = fields(
                body, _RESERVATION, disk_mb=int, memory_mb=int, system_cpu_percent=int
            )
            if data:
                service["resource_reservation"] = cast(Reservation, data)
        else:
            service["attached_devices"] = _attachments(body)
    return service


@register(
    OS.CISCO_NXOS,
    r"show virtual-service detail(?: name (?P<name>[^\s|]+))?",
    doc_template="show virtual-service detail [name <name>]",
)
class ShowVirtualServiceDetailParser(
    BaseParser[
        ShowVirtualServiceDetailResult, "ShowVirtualServiceDetailResultWithNulls"
    ]
):
    """Parse 'show virtual-service detail' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowVirtualServiceDetailResult:
        """Parse the CLI output."""
        services: dict[str, Service] = {}
        rows = raw_lines(output)
        for header, body in blocks(rows, r"Virtual service (\S+) detail"):
            insert(services, header[1], _service(body), header[0])
        return {"virtual_services": services}
