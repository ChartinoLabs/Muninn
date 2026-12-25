"""Parse IOS-XE 'show app-hosting infra' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import is_placeholder, system_lines
from .show_app_hosting_resource import CpuResources, resources

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_app_hosting_infra import (
        ShowAppHostingInfraResultWithNulls,
    )


PortNumber = Annotated[str, SchemaDoc("AppGigabitEthernet port number.")]


class InterfaceMapping(TypedDict):
    """Interface assigned to one application port."""

    interface_name: NotRequired[str]
    port_type: NotRequired[str]
    bandwidth: NotRequired[str]


class ShowAppHostingInfraResult(TypedDict):
    """IOx settings, application ports, and CPU resources."""

    iox_version: str
    app_signature_verification: NotRequired[str]
    caf_health: NotRequired[str]
    internal_working_directory: NotRequired[str]
    application_interface_mapping: NotRequired[dict[PortNumber, InterfaceMapping]]
    cpu: NotRequired[CpuResources]


_FIELDS = {
    "IOX version": "iox_version",
    "App signature verification": "app_signature_verification",
    "CAF Health": "caf_health",
    "Internal working directory": "internal_working_directory",
}
_HEADER = "AppGigabitEthernet Port # Interface Name Port Type Bandwidth"


def _port_cells(line: str, start: int, middle: int, end: int) -> tuple[str, str, str]:
    # A long name may push the following columns right. Use the header offsets
    # when a cell is empty so the remaining values stay in their columns.
    if match := re.fullmatch(r"(\S+)\s+(\S.*?)\s{2,}(\S+)", line[start:]):
        return match[1], match[2], match[3]
    return line[start:middle].strip(), line[middle:end].strip(), line[end:].strip()


def _mapping(lines: list[str]) -> dict[str, InterfaceMapping]:
    if not lines or lines[0].split() != _HEADER.split():
        raise ValueError(f"Invalid interface header: {lines[:1]}")
    header = lines[0]
    start = header.index("Interface Name")
    middle = header.index("Port Type")
    end = header.index("Bandwidth")
    ports: dict[str, InterfaceMapping] = {}
    rows = iter(lines[1:])
    for line in rows:
        port = line[:start].strip()
        if not port.isdecimal() or port in ports:
            raise ValueError(f"Invalid or duplicate port: {line}")
        if (
            len(line[start:].split()) == 1
            and len(line[start:].strip()) >= middle - start
        ):
            continuation = next(rows, "")
            if continuation[:middle].strip():
                raise ValueError(f"Invalid wrapped port: {line} / {continuation}")
            line += continuation
        name, kind, bandwidth = _port_cells(line, start, middle, end)
        if not (name or kind or bandwidth) or len(name.split()) > 1:
            raise ValueError(f"Invalid interface mapping: {line}")
        entry = ports[port] = InterfaceMapping()
        if not is_placeholder(name):
            entry["interface_name"] = canonical_interface_name(name, os=OS.CISCO_IOSXE)
        if not is_placeholder(kind):
            entry["port_type"] = kind
        if not is_placeholder(bandwidth):
            entry["bandwidth"] = bandwidth
    return ports


def _settings(lines: list[str]) -> dict:
    result: dict = {}
    for i, raw in enumerate(lines):
        line = raw.strip()
        if line == "Application Interface Mapping":
            result["application_interface_mapping"] = _mapping(lines[i + 1 :])
            break
        label, sep, value = line.partition(":")
        key = _FIELDS.get(label)
        if not sep or not key or key in result:
            raise ValueError(f"Invalid IOx setting: {line}")
        if not is_placeholder(value.strip()):
            result[key] = value.strip()
    if "iox_version" not in result:
        raise ValueError("Missing IOx version")
    return result


@register(OS.CISCO_IOSXE, "show app-hosting infra")
class ShowAppHostingInfraParser(
    BaseParser[ShowAppHostingInfraResult, "ShowAppHostingInfraResultWithNulls"]
):
    """Parse 'show app-hosting infra' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowAppHostingInfraResult:
        """Read IOx properties and the optional mapping before the CPU section."""
        lines = system_lines(output, cls.command, aligned=True)
        split = lines.index("CPU:") if "CPU:" in lines else len(lines)
        result = _settings(lines[:split])
        if split < len(lines):
            cpu = resources([line.strip() for line in lines[split:]])
            if cpu.keys() != {"cpu"}:
                raise ValueError(
                    f"Unexpected infrastructure resources: {lines[split:]}"
                )
            result.update(cpu)
        return cast(ShowAppHostingInfraResult, result)
