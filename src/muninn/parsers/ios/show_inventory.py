"""Parser for 'show inventory' command on IOS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ios.show_inventory import ShowInventoryResultWithNulls

ComponentName = Annotated[str, SchemaDoc("Inventory component name.")]
SerialNumber = Annotated[
    str, SchemaDoc("Serial number of another component with the same name.")
]


class InventoryItem(TypedDict):
    """Schema for a single inventory item."""

    name: str
    description: NotRequired[str]
    pid: NotRequired[str]
    vid: NotRequired[str]
    serial_number: NotRequired[str]


class ShowInventoryResult(TypedDict):
    """Schema for 'show inventory' parsed output."""

    inventory: dict[ComponentName, InventoryItem]
    additional_inventory: NotRequired[
        dict[ComponentName, dict[SerialNumber, InventoryItem]]
    ]


class _InventoryParser:
    """Parser for 'show inventory' command.

    Parses hardware inventory information including chassis, modules,
    power supplies, fans, and transceivers.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.INVENTORY,
            ParserTag.SYSTEM,
        }
    )

    _TRIM_PADDING: ClassVar[bool] = False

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

    @classmethod
    def _normalize_value(cls, value: str) -> str | None:
        """Normalize a field value, converting empty/N/A to None.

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
        """Build an InventoryItem from a PID/VID/SN regex match."""
        pid = cls._normalize_value(pid_match.group("pid"))
        vid = cls._normalize_value(pid_match.group("vid"))
        sn = cls._normalize_value(pid_match.group("sn"))

        item: InventoryItem = {
            "name": name,
        }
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
    def parse(cls, output: str) -> ShowInventoryResult:
        """Parse 'show inventory' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed inventory data keyed by component name.

        Raises:
            ValueError: If no inventory items found.
        """
        inventory: dict[str, InventoryItem] = {}
        additional: dict[str, dict[str, InventoryItem]] = {}
        current_name: str | None = None
        current_descr: str | None = None

        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue

            name_match = cls._NAME_DESCR_PATTERN.match(line)
            if name_match:
                current_name = name_match.group("name")
                current_descr = name_match.group("descr")
                if cls._TRIM_PADDING:
                    current_name = current_name.strip()
                    current_descr = current_descr.strip()
                    if current_name in inventory:
                        raise ValueError(f"Repeated inventory location: {current_name}")
                continue

            pid_match = cls._PID_VID_SN_PATTERN.match(line)
            if pid_match and current_name is not None:
                item = cls._build_item(current_name, current_descr or "", pid_match)
                previous = inventory.get(current_name)
                if (
                    previous
                    and (serial := previous.get("serial_number"))
                    and serial != item.get("serial_number")
                ):
                    additional.setdefault(current_name, {})[serial] = previous
                inventory[current_name] = item
                current_name = None
                current_descr = None

        if not inventory:
            msg = "No inventory items found in output"
            raise ValueError(msg)

        result = ShowInventoryResult(inventory=inventory)
        if additional:
            result["additional_inventory"] = additional
        return result


@register(OS.CISCO_IOS, r"show inventory raw")
@register(OS.CISCO_IOSXE, r"show inventory raw")
@register(OS.CISCO_IOS, "show inventory")
@register(OS.CISCO_IOSXE, "show inventory")
@register(OS.CISCO_NXOS, "show inventory")
class ShowInventoryParser(
    _InventoryParser, BaseParser[ShowInventoryResult, "ShowInventoryResultWithNulls"]
):
    """Parse IOS, IOS XE and NX-OS inventory."""


@register(OS.CISCO_ISE, "show inventory")
@register(OS.CISCO_ACI, "show inventory")
class ShowAciInventoryParser(
    _InventoryParser, BaseParser[ShowInventoryResult, "ShowInventoryResultWithNulls"]
):
    """ACI and ISE pad location labels and descriptions inside their quotes."""

    _TRIM_PADDING = True
