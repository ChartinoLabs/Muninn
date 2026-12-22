"""Parser for 'show hw-module fpd' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_hw_module_fpd import (
        ShowHwModuleFpdResultWithNulls,
    )

FpdName = Annotated[str, SchemaDoc("Device name from the FPD device column.")]
NodeLocation = Annotated[str, SchemaDoc("Node location.")]


class FpdDevice(TypedDict):
    """Schema for one field-programmable device on a card."""

    hardware_version: NotRequired[str]
    attributes: NotRequired[str]
    # Absent when the device reports N/A: the FPD has no upgrade status.
    status: NotRequired[str]
    running_version: NotRequired[str]
    programmed_version: NotRequired[str]


class FpdLocation(TypedDict):
    """Schema for one card location."""

    card_type: str
    fpds: dict[FpdName, FpdDevice]


class ShowHwModuleFpdResult(TypedDict):
    """Schema for 'show hw-module fpd' parsed output."""

    auto_upgrade_enabled: NotRequired[bool]
    locations: dict[NodeLocation, FpdLocation]


_NA_SENTINELS = frozenset({"", "N/A", "-"})


@register(OS.CISCO_IOSXR, "show hw-module fpd")
class ShowHwModuleFpdParser(
    BaseParser[ShowHwModuleFpdResult, "ShowHwModuleFpdResultWithNulls"]
):
    """Parser for 'show hw-module fpd' on 64-bit Cisco IOS-XR.

    Parses the field-programmable device (FPD) table: for each card location
    its card type and, per FPD, the hardware version, attribute flags,
    upgrade status, and running and programmed versions. A row for an FPD
    that is not ready carries only the location, card type, FPD name and
    status.

    Example output::

        Auto-upgrade:Enabled
        Location   Card type   HWver FPD device    ATR Status    Running Programd
        -------------------------------------------------------------------------
        0/RP0      A99-RP-F    1.0   CBC               CURRENT   59.13   59.13
        0/0        ASR-9903-LC       TimingIC-B-1      NOT READY
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    _AUTO_UPGRADE_PATTERN = re.compile(
        r"^Auto-upgrade\s*:\s*(?P<state>Enabled|Disabled)", re.IGNORECASE
    )

    # Status values are upper-case words (CURRENT, NEED UPGD, NOT READY, ...)
    # or N/A. ATR flags are one or two upper-case letters before the status.
    _ROW_PATTERN = re.compile(
        r"^(?P<location>\d+/\S+)\s+(?P<card>\S+)\s+"
        r"(?:(?P<hw>\d+\.\d+)\s+)?(?P<fpd>\S+)\s+"
        r"(?:(?P<atr>[A-Z]{1,2})\s+)?"
        r"(?P<status>N/A|[A-Z]{3,}(?: [A-Z]{3,})?)"
        r"(?:\s+(?P<running>\S+)\s+(?P<programmed>\S+))?\s*$"
    )

    @classmethod
    def _build_fpd(cls, match: re.Match[str]) -> FpdDevice:
        """Build one FPD entry from a table row.

        Args:
            match: Regex match for one table row.

        Returns:
            FPD entry holding only the fields present in the row.
        """
        fpd: FpdDevice = {}
        optional = (
            ("status", "status"),
            ("hardware_version", "hw"),
            ("attributes", "atr"),
            ("running_version", "running"),
            ("programmed_version", "programmed"),
        )
        for key, group in optional:
            value = match.group(group)
            if value is not None and value not in _NA_SENTINELS:
                fpd[key] = value
        return fpd

    @classmethod
    def parse(cls, output: str) -> ShowHwModuleFpdResult:
        """Parse 'show hw-module fpd' output on Cisco IOS-XR.

        Args:
            output: Raw CLI output from command.

        Returns:
            Auto-upgrade state and FPDs grouped by card location.

        Raises:
            ValueError: If no FPD rows are found.
        """
        result: ShowHwModuleFpdResult = {"locations": {}}

        for line in output.splitlines():
            stripped = line.strip()
            if not stripped:
                continue

            auto = cls._AUTO_UPGRADE_PATTERN.match(stripped)
            if auto:
                result["auto_upgrade_enabled"] = (
                    auto.group("state").lower() == "enabled"
                )
                continue

            row = cls._ROW_PATTERN.match(stripped)
            if not row:
                continue
            location = result["locations"].setdefault(
                row.group("location"), {"card_type": row.group("card"), "fpds": {}}
            )
            location["fpds"][row.group("fpd")] = cls._build_fpd(row)

        if not result["locations"]:
            msg = "No FPD rows found in output"
            raise ValueError(msg)

        return result
