"""Parser for 'show version brief' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from .show_version import VersionFields, VersionInfo

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_version_brief import (
        ShowVersionBriefResultWithNulls,
    )

InterfaceType = Annotated[str, SchemaDoc("Interface or controller type as printed.")]
StorageName = Annotated[str, SchemaDoc("Storage device name.")]


class StorageDevice(TypedDict):
    """Schema for a storage device entry."""

    size: str
    sector_size: NotRequired[int]


class ShowVersionBriefResult(VersionInfo):
    """Version information and brief interface and storage totals."""

    nvram: NotRequired[str]
    interfaces: NotRequired[dict[InterfaceType, int]]
    storage: NotRequired[dict[StorageName, StorageDevice]]


@register(OS.CISCO_IOSXR, "show version brief")
class ShowVersionBriefParser(
    BaseParser[ShowVersionBriefResult, "ShowVersionBriefResultWithNulls"]
):
    """Parser for 'show version brief' command on Cisco IOS-XR.

    Parses the abbreviated version output containing software version,
    ROM, device name, uptime, image file, and chassis information.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    _INTERFACE_COUNT = re.compile(
        r"^(?P<count>\d+)\s+(?P<type>.+?)(?:\s+interface\(s\))?\s*$",
        re.I,
    )

    _NVRAM = re.compile(
        r"^(?P<size>\S+)\s+bytes of non-volatile configuration memory",
        re.I,
    )

    _STORAGE = re.compile(
        r"^(?P<size>\S+)\s+bytes of\s+(?P<device>.+?)"
        r"(?:\s+\(Sector size\s+(?P<sector>\d+)\s+bytes\))?\s*\.\s*$",
        re.I,
    )

    @classmethod
    def _parse_totals(cls, line: str, result: dict[str, object]) -> None:
        """Collect interface counts and storage details from the brief output."""
        if match := cls._NVRAM.match(line):
            result["nvram"] = match.group("size") + " bytes"
            return

        if match := cls._STORAGE.match(line):
            storage = cast(dict[str, StorageDevice], result.setdefault("storage", {}))
            device: StorageDevice = {"size": match.group("size") + " bytes"}
            if match.group("sector"):
                device["sector_size"] = int(match.group("sector"))
            storage[match.group("device")] = device
            return

        if match := cls._INTERFACE_COUNT.match(line):
            interfaces = cast(dict[str, int], result.setdefault("interfaces", {}))
            interfaces[match.group("type").strip()] = int(match.group("count"))

    @classmethod
    def parse(cls, output: str) -> ShowVersionBriefResult:
        """Parse 'show version brief' output on Cisco IOS-XR.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed version brief information.

        Raises:
            ValueError: If the IOS XR software version banner is missing.
        """
        # Preserve the brief schema while sharing platform and build parsing.
        result = VersionFields.parse(output)
        result.pop("copyright_years", None)
        result.pop("config_register", None)
        for line in output.splitlines():
            cls._parse_totals(line.rstrip(), result)

        return cast(ShowVersionBriefResult, result)
