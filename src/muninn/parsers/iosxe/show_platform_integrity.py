"""Parser for 'show platform integrity' command on IOS-XE."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import MISSING, NUMBER, is_unset
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe.show_platform_integrity_sign import (
    BootInfo,
    BootLoaderEntry,
    BootSlotEntry,
    ImageFile,
    RegisterName,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_integrity import (
        ShowPlatformIntegrityResultWithNulls,
    )


class ShowPlatformIntegrityResult(TypedDict):
    """Platform, boot chain, OS images, and configuration registers."""

    platform: str
    boot: BootInfo
    os_version: str
    os_hashes: NotRequired[dict[ImageFile, str]]
    pcr_registers: NotRequired[dict[RegisterName, str]]
    signature_version: NotRequired[int]
    signature: NotRequired[str]


def _boot(lines: Lines) -> BootInfo:
    boot = BootInfo()
    seen = set()
    while row := lines.take(r"Boot\s+(\d+|Loader)\s+(Version|Hash):\s+(.+)"):
        field = row[2].lower()
        key = (row[1], field)
        if key in seen:
            raise ValueError(f"Duplicate boot field: {row[0]}")
        seen.add(key)
        if is_unset(row[3]):
            continue
        if row[1] == "Loader":
            entry = boot.setdefault("loader", BootLoaderEntry())
        else:
            slots = boot.setdefault("slots", {})
            entry = slots.setdefault(row[1], BootSlotEntry())
        if field == "version":
            entry["version"] = row[3]
        else:
            entry["hash"] = row[3]
    if not boot:
        raise ValueError(f"Expected boot information, got: {lines.next_line}")
    return boot


def _hashes(lines: Lines, name: str, value: str) -> dict[str, str]:
    hashes: dict[str, str] = {}
    seen = set()
    while row := lines.take(rf"({name}):\s+({value}|{MISSING})"):
        if row[1] in seen:
            raise ValueError(f"Duplicate measurement: {row[0]}")
        seen.add(row[1])
        if not is_unset(row[2]):
            hashes[row[1]] = row[2]
    return hashes


@register(OS.CISCO_IOSXE, "show platform integrity")
class ShowPlatformIntegrityParser(
    BaseParser[ShowPlatformIntegrityResult, "ShowPlatformIntegrityResultWithNulls"]
):
    """Parse platform integrity reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformIntegrityResult:
        """Read boot and OS measurements without requiring a signature."""
        lines = Lines(output, "show platform integrity")
        result = ShowPlatformIntegrityResult(
            platform=lines.expect(r"Platform:\s+(\S+)")[1],
            boot=_boot(lines),
            os_version=lines.expect(r"OS Version:\s+(.+)")[1],
        )
        if lines.take("OS Hashes:"):
            result["os_hashes"] = _hashes(lines, r"(?!PCR\d+:)\S+", r"[a-fA-F0-9]{32,}")
        if registers := _hashes(lines, r"PCR\d+", r"[a-fA-F0-9]+"):
            result["pcr_registers"] = registers
        if version := lines.take(rf"Signature version:\s+({NUMBER})"):
            if not is_unset(version[1]):
                result["signature_version"] = int(version[1])
            lines.expect("Signature:")
            parts = [lines.expect(r"[a-fA-F0-9]+")[0]]
            while part := lines.take(r"[a-fA-F0-9]+"):
                parts.append(part[0])
            result["signature"] = "".join(parts)
        lines.finish()
        return result
