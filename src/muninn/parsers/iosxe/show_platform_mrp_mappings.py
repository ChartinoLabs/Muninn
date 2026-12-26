"""Parse IOS-XE platform MRP ring mappings."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_mrp_mappings import (
        ShowPlatformMrpMappingsResultWithNulls,
    )


RingId = Annotated[str, SchemaDoc("MRP ring ID.")]


class Ring(TypedDict):
    """Mapping for a reported ring ID."""

    ring_instance: NotRequired[int]


class ShowPlatformMrpMappingsResult(TypedDict):
    """Ring instances indexed by ring ID."""

    rings: dict[RingId, Ring]


@register(OS.CISCO_IOSXE, "show platform mrp mappings")
class ShowPlatformMrpMappingsParser(
    BaseParser[ShowPlatformMrpMappingsResult, "ShowPlatformMrpMappingsResultWithNulls"]
):
    """Parse platform MRP ring mappings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformMrpMappingsResult:
        """Read MRP ring mappings from the CLI output."""
        lines = Lines(output, "show platform mrp mappings")
        lines.expect("MRP Ring-id Instance Mappings")
        lines.expect("-+")
        lines.expect(r"Ring-id\s+Ring-instance")
        lines.expect(r"-+\s+-+")
        instances: dict[str, Ring] = {}
        while lines.rows:
            row = lines.expect(rf"(\d+)\s+({NUMBER})")
            entry = Ring()
            if not is_unset(row[2]):
                entry["ring_instance"] = int(row[2])
            add(instances, row[1], entry, row[0])
        if not instances:
            raise ValueError("Missing MRP mappings")
        return ShowPlatformMrpMappingsResult(rings=instances)
