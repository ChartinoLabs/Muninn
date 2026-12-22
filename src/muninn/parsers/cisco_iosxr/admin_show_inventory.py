"""Parser for 'admin show inventory' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.admin_show_inventory import (
        AdminShowInventoryResultWithNulls,
    )

ComponentName = Annotated[str, SchemaDoc("Inventory component name.")]


class InventoryItem(TypedDict):
    """Schema for a single inventory item."""

    name: str
    description: NotRequired[str]
    pid: NotRequired[str]
    vid: NotRequired[str]
    serial_number: NotRequired[str]


class AdminShowInventoryResult(TypedDict):
    """Schema for 'admin show inventory' parsed output."""

    inventory: dict[ComponentName, InventoryItem]


@register(OS.CISCO_IOSXR, "admin show inventory")
class AdminShowInventoryParser(
    BaseParser[AdminShowInventoryResult, "AdminShowInventoryResultWithNulls"]
):
    """Parser for 'admin show inventory' command on Cisco IOS-XR.

    Parses hardware inventory information including chassis, modules,
    power supplies, fans, and transceivers from the admin context.

    Two output layouts are supported: the classic IOS-XR layout with quoted
    ``NAME: "...", DESCR: "..."`` lines, and the 64-bit IOS-XR System Admin
    layout with unquoted ``Name: ... Descr: ...`` and ``PID: ... VID: ...
    SN: ...`` columns.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INVENTORY})

    # Pattern for NAME/DESCR line: NAME: "...", DESCR: "..."
    _NAME_DESCR_PATTERN = re.compile(
        r'^NAME:\s*"(?P<name>[^"]+)"\s*,\s*DESCR:\s*"(?P<descr>[^"]*)"',
        re.IGNORECASE,
    )

    # Pattern for PID/VID/SN line: PID: ..., VID: ..., SN: ...
    _PID_VID_SN_PATTERN = re.compile(
        r"^PID:\s*(?P<pid>[^,]*?)\s*,\s*VID:\s*(?P<vid>[^,]*?)\s*,\s*SN:\s*(?P<sn>.*?)\s*$",
        re.IGNORECASE,
    )

    # System Admin layout: " Name: Rack 0     Descr: ASR 9902 Chassis"
    _SYSADMIN_NAME_PATTERN = re.compile(
        r"^Name:\s*(?P<name>.+?)\s+Descr:\s*(?P<descr>.*?)\s*$",
    )

    # System Admin layout: " PID: ASR-9902     VID: V01     SN: ABC1234"
    _SYSADMIN_PID_PATTERN = re.compile(
        r"^PID:\s*(?P<pid>\S*)\s+VID:\s*(?P<vid>\S*)\s+SN:\s*(?P<sn>\S*)\s*$",
    )

    @classmethod
    def _normalize_value(cls, value: str) -> str | None:
        """Normalize a field value, converting empty or N/A to None.

        Args:
            value: Raw field value from CLI output.

        Returns:
            Normalized value or None if empty/N/A.
        """
        value = value.strip()
        if not value or value.upper() == "N/A":
            return None
        return value

    @classmethod
    def _build_item(
        cls, name: str, descr: str, pid_match: re.Match[str]
    ) -> InventoryItem:
        """Build an InventoryItem from parsed NAME/DESCR and PID/VID/SN match.

        Args:
            name: Component name from NAME field.
            descr: Component description from DESCR field.
            pid_match: Regex match for the PID/VID/SN line.

        Returns:
            Populated inventory item with only non-empty fields.
        """
        pid = cls._normalize_value(pid_match.group("pid"))
        vid = cls._normalize_value(pid_match.group("vid"))
        sn = cls._normalize_value(pid_match.group("sn"))

        item: InventoryItem = {"name": name}
        if descr:
            item["description"] = descr
        if pid:
            item["pid"] = pid
        if vid:
            item["vid"] = vid
        if sn:
            item["serial_number"] = sn
        return item

    @classmethod
    def parse(cls, output: str) -> AdminShowInventoryResult:
        """Parse 'admin show inventory' output on Cisco IOS-XR.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed inventory data keyed by component name.

        Raises:
            ValueError: If no inventory items found.
        """
        inventory: dict[str, InventoryItem] = {}
        current_name: str | None = None
        current_descr: str | None = None

        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue

            name_match = cls._NAME_DESCR_PATTERN.match(
                line
            ) or cls._SYSADMIN_NAME_PATTERN.match(line)
            if name_match:
                current_name = name_match.group("name")
                current_descr = name_match.group("descr")
                continue

            pid_match = cls._PID_VID_SN_PATTERN.match(
                line
            ) or cls._SYSADMIN_PID_PATTERN.match(line)
            if pid_match and current_name is not None:
                inventory[current_name] = cls._build_item(
                    current_name, current_descr or "", pid_match
                )
                current_name = None
                current_descr = None

        if not inventory:
            msg = "No inventory items found in output"
            raise ValueError(msg)

        return AdminShowInventoryResult(inventory=inventory)
