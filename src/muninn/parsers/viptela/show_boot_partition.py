"""Parse boot partition versions on Viptela OS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._sdwan import insert
from muninn.parsers.iosxe._sdwan_tables import cells, missing, table
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.viptela.show_boot_partition import (
        ShowBootPartitionResultWithNulls,
    )

PartitionId = Annotated[str, SchemaDoc("Boot partition number.")]


class BootPartition(TypedDict):
    """Version and timestamp of an installed image."""

    active: NotRequired[bool]
    version: NotRequired[str]
    timestamp: NotRequired[str]


class ShowBootPartitionResult(TypedDict):
    """Installed images keyed by partition."""

    partitions: dict[PartitionId, BootPartition]


@register(OS.CISCO_VIPTELA, "show boot-partition")
class ShowBootPartitionParser(
    BaseParser[ShowBootPartitionResult, "ShowBootPartitionResultWithNulls"]
):
    """Read the boot partition table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowBootPartitionResult:
        """Keep the active marker only where printed."""
        header, rows = table(output, "PARTITION ACTIVE VERSION TIMESTAMP")
        result = ShowBootPartitionResult(partitions={})
        for line in rows:
            partition, active, version, timestamp = cells(line, header)
            if not partition.isdecimal() or not any((active, version, timestamp)):
                raise ValueError(f"Invalid boot partition: {line}")
            entry = BootPartition()
            if active == "X":
                entry["active"] = True
            elif not missing(active):
                raise ValueError(f"Invalid active marker: {line}")
            if not missing(version):
                entry["version"] = version
            if not missing(timestamp):
                entry["timestamp"] = timestamp
            insert(result["partitions"], partition, entry, line)
        return result
