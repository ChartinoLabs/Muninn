"""Parse IOS-XE show system integrity all measurement nonce <nonce> output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import PLACEHOLDER, Lines, has_value
from muninn.parsers.iosxe._system_integrity import (
    Chassis,
    Location,
    Signature,
    Slot,
    locations,
    signature,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_system_integrity_all_measurement_nonce import (
        ShowSystemIntegrityAllMeasurementNonceResultWithNulls,
    )


BootVersion = Annotated[str, SchemaDoc("Boot stage version.")]
ImageName = Annotated[str, SchemaDoc("OS image or package filename.")]
Register = Annotated[str, SchemaDoc("Platform configuration register name.")]


class OperatingSystem(TypedDict):
    """OS version and image hashes."""

    version: str
    hashes: dict[ImageName, str]


class Measurement(Location):
    """Boot and OS measurements for a single location."""

    platform: str
    boot_hashes: dict[BootVersion, str]
    os: OperatingSystem
    registers: dict[Register, str]
    signature: Signature


def _hashes(lines: Lines, heading: str) -> dict[str, str]:
    lines.expect(heading)
    hashes: dict[str, str] = {}
    seen = set()
    while row := lines.take(rf"(\S+):\s+([a-fA-F0-9]+|{PLACEHOLDER})"):
        if row[1] in seen:
            raise ValueError(f"Duplicate measurement: {row[0]}")
        seen.add(row[1])
        if has_value(row[2]):
            hashes[row[1]] = row[2]
    if not seen:
        raise ValueError(f"Missing hashes after {heading} {lines.next_line}")
    return hashes


def _read_measurement(lines: Lines, location: Location) -> Measurement:
    platform = lines.expect(r"Platform:\s+(.+)")[1]
    boot = _hashes(lines, "Boot Hashes:")
    lines.expect("OS:")
    version = lines.expect(r"Version:\s+(.+)")[1]
    return Measurement(
        **location,
        platform=platform,
        boot_hashes=boot,
        os=OperatingSystem(version=version, hashes=_hashes(lines, "Hashes:")),
        registers=_hashes(lines, "Registers:"),
        signature=signature(lines),
    )


class ShowSystemIntegrityAllMeasurementNonceResult(TypedDict):
    """Integrity data by chassis and slot."""

    chassis: dict[Chassis, dict[Slot, Measurement]]


@register(
    OS.CISCO_IOSXE,
    r"show system integrity all measurement nonce (?P<nonce>\d+)",
    doc_template="show system integrity all measurement nonce <nonce>",
)
class ShowSystemIntegrityAllMeasurementNonceParser(
    BaseParser[
        ShowSystemIntegrityAllMeasurementNonceResult,
        "ShowSystemIntegrityAllMeasurementNonceResultWithNulls",
    ]
):
    """Parse show system integrity all measurement nonce <nonce>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowSystemIntegrityAllMeasurementNonceResult:
        """Read show system integrity all measurement nonce <nonce> output."""
        return {"chassis": locations(output, _read_measurement)}
