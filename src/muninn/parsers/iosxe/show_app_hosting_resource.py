"""Parse IOS-XE 'show app-hosting resource' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import is_placeholder, system_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_app_hosting_resource import (
        ShowAppHostingResourceResultWithNulls,
    )


class CpuResources(TypedDict):
    """CPU quota and availability in the printed units."""

    quota_percent: NotRequired[int]
    available_percent: NotRequired[int]
    quota_units: NotRequired[int]
    available_units: NotRequired[int]


class MemoryResources(TypedDict):
    """Application memory quota and availability."""

    quota_mb: NotRequired[int]
    available_mb: NotRequired[int]


class StorageSpace(TypedDict):
    """Application storage capacity and availability."""

    total_mb: NotRequired[int]
    available_mb: NotRequired[int]


class ShowAppHostingResourceResult(TypedDict):
    """Resources for hosted applications."""

    cpu: NotRequired[CpuResources]
    vcpu_count: NotRequired[int]
    memory: NotRequired[MemoryResources]
    storage_space: NotRequired[StorageSpace]


_LABELS = {
    "CPU:": "cpu",
    "VCPU:": "vcpu",
    "Memory:": "memory",
    "Storage space:": "storage_space",
}
_FIELDS = {
    "cpu": {
        ("Quota", "Percentage"): "quota_percent",
        ("Available", "Percentage"): "available_percent",
        ("Quota", "Units"): "quota_units",
        ("Available", "Units"): "available_units",
    },
    "memory": {("Quota", "MB"): "quota_mb", ("Available", "MB"): "available_mb"},
    "storage_space": {("Total", "MB"): "total_mb", ("Available", "MB"): "available_mb"},
    "vcpu": {("Count", None): "vcpu_count"},
}


def _resource(line: str, section: str, result: dict) -> None:
    match = re.fullmatch(r"(\w+):\s*([^()]+?)(?:\((\w+)\))?", line)
    if not match:
        raise ValueError(f"Invalid resource: {line}")
    label, number, unit = match.groups()
    number = number.strip()
    if (
        unit is None
        and is_placeholder(number)
        and any(label == field for field, _ in _FIELDS[section])
    ):
        return
    key = _FIELDS[section].get((label, unit))
    if not key:
        raise ValueError(f"Unexpected resource: {line}")
    if is_placeholder(number):
        return
    values = result if section == "vcpu" else result.setdefault(section, {})
    if key in values or not number.isdecimal():
        raise ValueError(f"Invalid or duplicate resource: {line}")
    values[key] = int(number)


def resources(lines: list[str]) -> ShowAppHostingResourceResult:
    """Read resource sections common to the resource and infra commands."""
    result: dict = {}
    section = None
    seen: set[str] = set()
    for line in lines:
        if line in _LABELS:
            section = _LABELS[line]
            if section in seen:
                raise ValueError(f"Repeated resource section: {line}")
            seen.add(section)
        elif section:
            _resource(line, section, result)
        else:
            raise ValueError(f"Missing resource section: {line}")
    if not result:
        raise ValueError("Missing resource values")
    return cast(ShowAppHostingResourceResult, result)


@register(OS.CISCO_IOSXE, "show app-hosting resource")
class ShowAppHostingResourceParser(
    BaseParser[ShowAppHostingResourceResult, "ShowAppHostingResourceResultWithNulls"]
):
    """Parse 'show app-hosting resource' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowAppHostingResourceResult:
        """Read each labeled resource section."""
        return resources(system_lines(output, cls.command))
