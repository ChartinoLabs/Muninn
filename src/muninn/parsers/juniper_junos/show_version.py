"""Parser for 'show version' command on Juniper Junos."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._chassis import present

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_version import ShowVersionResultWithNulls


class SoftwarePackage(TypedDict):
    """Schema for a software package entry."""

    name: str
    version: str


class ShowVersionResult(TypedDict):
    """Schema for 'show version' parsed output.

    Captures hostname, model, Junos version, and installed software packages
    from Juniper Junos devices (MX, EX, QFX, SRX, etc.).
    """

    hostname: str
    model: str
    junos_version: NotRequired[str]
    software_packages: NotRequired[list[SoftwarePackage]]


@register(OS.JUNIPER_JUNOS, "show version")
class ShowVersionParser(BaseParser[ShowVersionResult, "ShowVersionResultWithNulls"]):
    """Parser for 'show version' command on Juniper Junos.

    Parses system version, model, hostname, and installed software packages.
    Supports output from single-chassis and multi-node (cluster) devices.
    When multiple FPCs or nodes are present, only the first node is parsed.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.INVENTORY,
            ParserTag.SYSTEM,
        }
    )

    # Header line pattern for FPC/node sections (e.g., "fpc0:", "node0:")
    _NODE_HEADER = re.compile(r"^(?:fpc|node)\d+:\s*$")

    # Separator line of dashes
    _SEPARATOR = re.compile(r"^-{5,}\s*$")

    # Hostname, Model, Junos version
    _HOSTNAME = re.compile(r"^\s*Hostname:\s+(?P<hostname>\S+)\s*$")
    _MODEL = re.compile(r"^\s*Model:\s+(?P<model>\S+)\s*$")
    _JUNOS_VERSION = re.compile(r"^\s*Junos:\s+(?P<version>\S+)\s*$")

    # Software package line: "JUNOS Base OS boot [18.2R2-S1]" or
    # non-JUNOS packages like "labpkg [7.0]", "CHEF client bundle [...]"
    _PACKAGE = re.compile(
        r"^\s*(?P<name>.+?)\s+\[(?P<version>[^\]]+)\]\s*$",
    )

    # Junos prompt lines like "{master:0}" or "{primary:node0}"
    _PROMPT = re.compile(r"^\{.+\}\s*$")

    @classmethod
    def _is_skippable(cls, stripped: str) -> bool:
        """Return True if the line should be skipped entirely."""
        if not stripped:
            return True
        if cls._SEPARATOR.match(stripped):
            return True
        return bool(cls._PROMPT.match(stripped))

    @classmethod
    def _field(cls, row: str, result: dict[str, object], *, strict: bool) -> bool:
        fields = (
            ("hostname", cls._HOSTNAME),
            ("model", cls._MODEL),
            ("junos_version", cls._JUNOS_VERSION),
        )
        for field, pattern in fields:
            if match := pattern.fullmatch(row):
                if strict and field in result:
                    raise ValueError(f"Duplicate version field: {row}")
                if not strict or field != "junos_version" or present(match[1]):
                    result.setdefault(field, match[1])
                return True
        return False

    @classmethod
    def parse_version_lines(
        cls, rows: list[str], *, strict: bool = True
    ) -> ShowVersionResult:
        """Parse one version block, including packages in CLI order."""
        result: dict[str, object] = {}
        packages: list[SoftwarePackage] = []
        for row in rows:
            if cls._is_skippable(row.strip()):
                continue
            if cls._field(row, result, strict=strict):
                continue
            if package := cls._PACKAGE.fullmatch(row):
                packages.append(
                    SoftwarePackage(name=package["name"], version=package["version"])
                )
            elif strict:
                raise ValueError(f"Invalid version row: {row}")
        if packages:
            result["software_packages"] = packages
        missing = [f for f in ("hostname", "model") if f not in result]
        if missing:
            raise ValueError(f"Missing required fields: {', '.join(missing)}")
        return cast(ShowVersionResult, result)

    @classmethod
    def _extract_first_node_lines(cls, output: str) -> list[str]:
        """Extract lines belonging to the first FPC/node section only.

        For multi-node output (e.g., SRX clusters or EX virtual chassis),
        only the first section is returned to avoid duplicate data.
        """
        lines: list[str] = []
        first_node_parsed = False

        for line in output.splitlines():
            stripped = line.strip()

            if cls._NODE_HEADER.match(stripped):
                if first_node_parsed:
                    break
                first_node_parsed = True
                continue

            lines.append(line)

        return lines

    @classmethod
    def parse(cls, output: str) -> ShowVersionResult:
        """Parse 'show version' output on Juniper Junos.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed version information.

        Raises:
            ValueError: If required fields cannot be parsed.
        """
        return cls.parse_version_lines(
            cls._extract_first_node_lines(output), strict=False
        )
