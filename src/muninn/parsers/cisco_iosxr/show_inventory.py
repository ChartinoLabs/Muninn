"""Parser for 'show inventory' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_inventory import ShowInventoryResultWithNulls

ComponentName = Annotated[str, SchemaDoc("Inventory component name.")]


class InventoryItem(TypedDict):
    """Schema for a single inventory entry."""

    description: NotRequired[str]
    pid: NotRequired[str]
    vid: NotRequired[str]
    sn: NotRequired[str]


class ShowInventoryResult(TypedDict):
    """Schema for 'show inventory' parsed output.

    Dict keyed by inventory item NAME.
    """


# Sentinel values that mean "no data" in IOS-XR inventory output.
_NA_SENTINELS = frozenset({"N/A", "n/a", "NA", ""})


@register(OS.CISCO_IOSXR, "show inventory")
@register(OS.CISCO_IOSXR, "show inventory raw")
class ShowInventoryParser(
    BaseParser[dict[ComponentName, InventoryItem], "ShowInventoryResultWithNulls"]
):
    """Parser for 'show inventory' command on Cisco IOS-XR.

    Produces a dict keyed by inventory item NAME. Each value contains
    the non-empty fields: description, pid, vid, sn.
    Fields whose raw value is empty or "N/A" are omitted.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INVENTORY})

    _NAME_DESCR_PATTERN = re.compile(
        r'^NAME:\s+"(?P<name>[^"]+)"'
        r',\s+DESCR:\s+"(?P<descr>[^"]*)"'
    )
    _PID_VID_SN_PATTERN = re.compile(
        r"^PID:\s*(?P<pid>[^,]*?)\s*"
        r",\s*VID:\s*(?P<vid>[^,]*?)\s*"
        r",\s*SN:\s*(?P<sn>.*?)\s*$"
    )

    @classmethod
    def _parse_pid_vid_sn(cls, line: str, item: InventoryItem) -> None:
        """Extract PID, VID, and SN fields from a PID line into *item*.

        Fields whose value is empty or a known sentinel are omitted.
        """
        pid_match = cls._PID_VID_SN_PATTERN.match(line)
        if not pid_match:
            return

        for field, group in (("pid", "pid"), ("vid", "vid"), ("sn", "sn")):
            value = pid_match.group(group).strip()
            if value and value not in _NA_SENTINELS:
                item[field] = value

    @classmethod
    def parse(cls, output: str) -> dict[ComponentName, InventoryItem]:
        """Parse 'show inventory' output on Cisco IOS-XR.

        Args:
            output: Raw CLI output from command.

        Returns:
            Dict keyed by inventory item NAME.

        Raises:
            ValueError: If no inventory entries are found.
        """
        result: dict[str, InventoryItem] = {}
        item: InventoryItem | None = None
        for line in output.splitlines():
            if line.startswith("NAME:"):
                item = None
                if match := cls._NAME_DESCR_PATTERN.match(line):
                    item = result[match["name"]] = {}
                    descr = match["descr"].strip()
                    if descr and descr not in _NA_SENTINELS:
                        item["description"] = descr
            elif item is not None and line.startswith("PID:"):
                cls._parse_pid_vid_sn(line.rstrip(), item)
                item = None

        if not result:
            msg = "No inventory entries found in output"
            raise ValueError(msg)

        return result
