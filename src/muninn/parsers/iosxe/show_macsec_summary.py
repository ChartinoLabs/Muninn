"""Parser for 'show macsec summary' command on IOS-XE."""

import re
from collections.abc import Callable
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_macsec_summary import ShowMacsecSummaryResultWithNulls


class MacsecSummaryInterface(TypedDict):
    """Schema for MACsec summary interface counters."""

    transmit_sc: int
    receive_sc: int


class MacsecCapableInterface(TypedDict):
    """Schema for MACsec-capable interface details."""

    extension: str
    installed_rx_sc: NotRequired[int]


class MacsecEnabledInterface(TypedDict):
    """Schema for MACsec-enabled interface details."""

    receive_sc: int
    vlan: int


class ShowMacsecSummaryResult(TypedDict):
    """Schema for 'show macsec summary' parsed output."""

    has_secure_channels: NotRequired[bool]
    summary_interfaces: NotRequired[dict[InterfaceName, MacsecSummaryInterface]]
    macsec_capable: NotRequired[dict[InterfaceName, MacsecCapableInterface]]
    macsec_enabled: NotRequired[dict[InterfaceName, MacsecEnabledInterface]]


@register(OS.CISCO_IOSXE, "show macsec summary")
class ShowMacsecSummaryParser(
    BaseParser[ShowMacsecSummaryResult, "ShowMacsecSummaryResultWithNulls"]
):
    """Parser for 'show macsec summary' command."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.MACSEC,
            ParserTag.SECURITY,
        }
    )

    _NO_CHANNELS_PATTERN = re.compile(r"^%?\s*No\s+Secure\s+Channels\.?$", re.I)
    _SUMMARY_HEADER = re.compile(r"^Interface\s+Transmit\s+SC\s+Receive\s+SC$", re.I)
    _CAPABLE_HEADER = re.compile(r"^MACsec\s+Capable\s+Interface", re.I)
    _ENABLED_HEADER = re.compile(r"^MACsec\s+Enabled\s+Interface", re.I)
    _SEPARATOR = re.compile(r"^[-=\s]+$")

    @staticmethod
    def _normalize_interface(interface: str) -> str:
        return canonical_interface_name(interface, os=OS.CISCO_IOSXE)

    @classmethod
    def _parse_summary_parts(
        cls, parts: list[str], result: ShowMacsecSummaryResult
    ) -> bool:
        if len(parts) != 3:
            return False
        interface = cls._normalize_interface(parts[0].strip())
        result["summary_interfaces"][interface] = {
            "transmit_sc": int(parts[1].strip()),
            "receive_sc": int(parts[2].strip()),
        }
        return True

    @classmethod
    def _parse_capable_parts(
        cls, parts: list[str], result: ShowMacsecSummaryResult
    ) -> bool:
        if len(parts) < 2:
            return False
        interface = cls._normalize_interface(parts[0].strip())
        entry: MacsecCapableInterface = {"extension": parts[1].strip()}
        if len(parts) >= 3 and parts[2].strip():
            entry["installed_rx_sc"] = int(parts[2].strip())
        result["macsec_capable"][interface] = entry
        return True

    @classmethod
    def _parse_enabled_parts(
        cls, parts: list[str], result: ShowMacsecSummaryResult
    ) -> bool:
        if len(parts) >= 4 and parts[1].strip() == ":":
            parts = [parts[0], parts[2], parts[3]]
        if len(parts) < 3:
            return False
        interface = cls._normalize_interface(
            parts[0].strip().removesuffix(":").rstrip()
        )
        result["macsec_enabled"][interface] = {
            "receive_sc": int(parts[1].strip()),
            "vlan": int(parts[2].strip()),
        }
        return True

    _HEADER_MODE_MAP: list[tuple[re.Pattern[str], str]] = [
        (_SUMMARY_HEADER, "summary"),
        (_CAPABLE_HEADER, "capable"),
        (_ENABLED_HEADER, "enabled"),
    ]

    @classmethod
    def _match_header(cls, line: str) -> str | None:
        """Return the mode name if line matches a section header."""
        for pattern, mode in cls._HEADER_MODE_MAP:
            if pattern.match(line):
                return mode
        return None

    @classmethod
    def _process_line(
        cls,
        line: str,
        mode: str | None,
        result: ShowMacsecSummaryResult,
        handlers: dict[str, Callable[[list[str], ShowMacsecSummaryResult], bool]],
    ) -> tuple[str | None, bool]:
        """Process a single line. Returns (new_mode, should_return_early)."""
        if cls._NO_CHANNELS_PATTERN.match(line):
            result["has_secure_channels"] = False
            return mode, True

        header_mode = cls._match_header(line)
        if header_mode is not None:
            if header_mode == "summary":
                result.setdefault("summary_interfaces", {})
            elif header_mode == "capable":
                result.setdefault("macsec_capable", {})
            else:
                result.setdefault("macsec_enabled", {})
            return header_mode, False

        if mode == "capable":
            parts = re.split(r"\s{2,}", line)
        else:
            parts = line.split()
        if mode in handlers:
            handlers[mode](parts, result)

        return mode, False

    @classmethod
    def parse(cls, output: str) -> ShowMacsecSummaryResult:
        """Parse 'show macsec summary' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed MACsec summary.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        result: ShowMacsecSummaryResult = {}
        mode: str | None = None
        handlers: dict[str, Callable[[list[str], ShowMacsecSummaryResult], bool]] = {
            "summary": cls._parse_summary_parts,
            "capable": cls._parse_capable_parts,
            "enabled": cls._parse_enabled_parts,
        }

        for line in output.splitlines():
            line = line.strip()
            if not line or cls._SEPARATOR.match(line):
                continue

            mode, early_return = cls._process_line(line, mode, result, handlers)
            if early_return:
                return result

        summary = result.get("summary_interfaces", {})
        capable = result.get("macsec_capable", {})
        enabled = result.get("macsec_enabled", {})
        if summary or capable or enabled:
            if (
                any(row["transmit_sc"] or row["receive_sc"] for row in summary.values())
                or any(row.get("installed_rx_sc") for row in capable.values())
                or any(row["receive_sc"] for row in enabled.values())
            ):
                result["has_secure_channels"] = True
            elif summary:
                result["has_secure_channels"] = False
            return result
        msg = "No MACsec summary data found"
        raise ValueError(msg)
