"""Parse IOS-XE show license udi output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_license_udi import ShowLicenseUdiResultWithNulls


SerialNumber = Annotated[str, SchemaDoc("Product serial number.")]
Role = Annotated[str, SchemaDoc("Product role in the HA system.")]


class Device(TypedDict):
    """Device identity."""

    pid: str
    serial: str
    slot_id: NotRequired[str]
    udi: NotRequired[str]


class Member(TypedDict):
    """Product identified by serial number and role."""

    pid: str


class ShowLicenseUdiResult(TypedDict):
    """Local UDI and HA members."""

    device: Device
    ha_udi: NotRequired[dict[SerialNumber, dict[Role, Member]]]


_ID = re.compile(r"([^:]+):\s*PID:([^,\s]+),SN:(\S+)")


def _slot(line: str) -> Device:
    slot, pid, serial, udi = line.split()
    entry = Device(pid=pid, serial=serial)
    if slot.lower() not in {"-", "none", "n/a"}:
        entry["slot_id"] = slot
    if udi.lower() not in {"-", "none", "n/a"}:
        entry["udi"] = udi
    return entry


@register(OS.CISCO_IOSXE, r"show license udi")
class ShowLicenseUdiParser(
    BaseParser[ShowLicenseUdiResult, "ShowLicenseUdiResultWithNulls"]
):
    """Parse license udi data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowLicenseUdiResult:
        """Extract the reported values."""
        devices: list[Device] = []
        members: dict[str, dict[str, Member]] = {}
        for raw in output.splitlines():
            line = raw.strip()
            if match := _ID.fullmatch(line):
                role, pid, serial = match.groups()
                if role != "UDI":
                    add(members.setdefault(serial, {}), role, Member(pid=pid), line)
                    continue
                devices.append(Device(pid=pid, serial=serial))
            elif re.match(r"(?!SlotID\b)[\w/*-]+\s+\S+\s{2,}", line):
                devices.append(_slot(line))
            elif re.match(r"(?:UDI:|[^:]+:\s*PID:)", line):
                raise ValueError(f"Malformed UDI: {line}")
        if len(devices) != 1:
            raise ValueError("Expected one local UDI")
        result = ShowLicenseUdiResult(device=devices[0])
        if members:
            result["ha_udi"] = members
        return result
