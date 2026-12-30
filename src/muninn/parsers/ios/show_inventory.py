"""Parser for 'show inventory' command on IOS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines as asa_lines
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ios.show_inventory import ShowInventoryResultWithNulls

ComponentName = Annotated[
    str, SchemaDoc("Inventory component name, or serial number when NAME is empty.")
]
SerialNumber = Annotated[
    str, SchemaDoc("Serial number of another component with the same name.")
]


class InventoryItem(TypedDict):
    """Schema for a single inventory item."""

    name: NotRequired[str]
    description: NotRequired[str]
    pid: NotRequired[str]
    vid: NotRequired[str]
    serial_number: NotRequired[str]
    oid: NotRequired[str]


class ShowInventoryResult(TypedDict):
    """Schema for 'show inventory' parsed output."""

    inventory: dict[ComponentName, InventoryItem]
    additional_inventory: NotRequired[
        dict[ComponentName, dict[SerialNumber, InventoryItem]]
    ]


def _join_wrapped_fields(output: str) -> str:
    """Join terminal wraps inside a quoted inventory field."""
    return re.sub(
        r'((?:NAME|Name|DESCR): *"[^"\r\n]*)\r?\n(?=[^"\r\n]*")', r"\1", output
    )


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
        cls, name: str | None, descr: str, pid_match: re.Match[str]
    ) -> InventoryItem:
        """Build an InventoryItem from a PID/VID/SN regex match."""
        pid = cls._normalize_value(pid_match.group("pid"))
        vid = cls._normalize_value(pid_match.group("vid"))
        sn = cls._normalize_value(pid_match.group("sn"))

        item = InventoryItem()
        if name is not None:
            item["name"] = name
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
    def _unnamed_inventory(cls, output: str) -> ShowInventoryResult:
        """A chassis without a NAME still prints its serial number."""
        if cls._TRIM_PADDING or not re.search(r'NAME:\s*""', output):
            raise ValueError("No inventory items found in output")
        rows = Lines(_join_wrapped_fields(output), r"show inventory(?: raw)?")
        inventory: dict[str, InventoryItem] = {}
        while rows.rows:
            header = rows.expect(r'NAME:\s*""\s*,\s*DESCR:\s*"([^"]*)"')
            pid = rows.expect(cls._PID_VID_SN_PATTERN.pattern)
            item = cls._build_item(None, header[1].strip(), pid)
            for key in ("description", "pid", "vid"):
                if is_placeholder(item.get(key, "")):
                    item.pop(key, None)
            serial = item.get("serial_number")
            if not serial or is_placeholder(serial):
                raise ValueError(f"Missing inventory identifier: {pid[0]}")
            add(inventory, serial, item, pid[0])
        return ShowInventoryResult(inventory=inventory)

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
            return cls._unnamed_inventory(output)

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


@register(OS.CISCO_ASA, "show inventory")
@register(
    OS.CISCO_IOSXE,
    r'show inventory "(?P<name>[^"|]+)"',
    doc_template='show inventory "<name>"',
)
@register(OS.CISCO_IOSXE, "show inventory OID")
class ShowInventorySelectionParser(
    _InventoryParser, BaseParser[ShowInventoryResult, "ShowInventoryResultWithNulls"]
):
    """Validate the selected NAME/PID pairs and their optional object IDs."""

    @classmethod
    def _normalize_value(cls, value: str) -> str | None:
        value = value.strip()
        return None if is_placeholder(value) else value

    @classmethod
    def _items(cls, output: str) -> list[InventoryItem]:
        output = _join_wrapped_fields(output)
        lines = asa_lines(output)
        if lines and re.fullmatch(r"show_inventory_all -?\d+", lines[0]):
            lines.pop(0)
        if lines and re.fullmatch(
            r"(?:[\w.-]+[#>]\s*)?sh inventory(?: .+)?", lines[0], re.I
        ):
            lines.pop(0)
        items: list[InventoryItem] = []
        rows = iter(lines)
        line = next(rows, "")
        while line:
            if not (header := cls._NAME_DESCR_PATTERN.fullmatch(line)):
                raise ValueError(f"Unexpected inventory row: {line}")
            pid_line = next(rows, "")
            if not (pid := cls._PID_VID_SN_PATTERN.fullmatch(pid_line)):
                raise ValueError(f"Expected PID after {line}: {pid_line}")
            item = cls._build_item(
                header["name"], cls._normalize_value(header["descr"]) or "", pid
            )
            line = next(rows, "")
            if line.startswith("OID:"):
                oid = cls._normalize_value(line.removeprefix("OID:"))
                if oid:
                    if not re.fullmatch(r"\d+(?:\.\d+)+", oid):
                        raise ValueError(f"Invalid inventory OID: {line}")
                    item["oid"] = oid
                line = next(rows, "")
            items.append(item)
        if not items:
            raise ValueError("No inventory items found in output")
        return items

    @classmethod
    def parse(cls, output: str) -> ShowInventoryResult:
        """Key components by name and distinguish repeated names by serial."""
        inventory: dict[str, InventoryItem] = {}
        additional: dict[str, dict[str, InventoryItem]] = {}
        for item in cls._items(output):
            name = item["name"]
            if previous := inventory.get(name):
                # The component without a serial can only go in the main map.
                if not previous.get("serial_number"):
                    previous, item = item, previous
                serial = previous.get("serial_number")
                others = additional.setdefault(name, {})
                if (
                    not serial
                    or serial in others
                    or serial == item.get("serial_number")
                    or item.get("serial_number") in others
                ):
                    raise ValueError(f"Repeated inventory location: {name}")
                others[serial] = previous
            inventory[name] = item

        result = ShowInventoryResult(inventory=inventory)
        if additional:
            result["additional_inventory"] = additional
        return result
