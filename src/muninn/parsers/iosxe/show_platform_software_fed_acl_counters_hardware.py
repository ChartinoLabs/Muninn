"""Parse IOS-XE cumulative FED ACL hardware counters."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_acl_counters_hardware import (
        ShowFedAclCountersHardwareResultWithNulls,
    )


CounterId = Annotated[str, SchemaDoc("Hardware counter ID.")]


class HardwareCounter(TypedDict):
    """Counter name and cumulative frames across all ASICs."""

    name: str
    frames: NotRequired[int]


class ShowFedAclCountersHardwareResult(TypedDict):
    """Cumulative ACL counters by hexadecimal ID."""

    counters: dict[CounterId, HardwareCounter]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) acl counters hardware",
    doc_template="show platform software fed <mode> acl counters hardware",
)
class ShowFedAclCountersHardwareParser(
    BaseParser[
        ShowFedAclCountersHardwareResult, "ShowFedAclCountersHardwareResultWithNulls"
    ]
):
    """Parse cumulative FED ACL hardware counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedAclCountersHardwareResult:
        """Read cumulative FED ACL hardware counters."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect(r"=+ Cumulative Stats Across All Asics =+")
        counters: dict[str, HardwareCounter] = {}
        while lines.rows and not lines.take(r"=+"):
            row = lines.expect(rf"(.+?)\s+\((0x[\da-fA-F]+)\):\s+{NUMBER} frames")
            entry = HardwareCounter(name=row[1])
            if row[3]:
                entry["frames"] = int(row[3])
            add(counters, row[2], entry, row[0])
        lines.finish()
        if not counters:
            raise ValueError("Missing hardware counters")
        return {"counters": counters}
