"""Parse IOS-XE FED ACL event statistics."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import cli_lines
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_acl_statistics_events import (
        ShowFedAclStatisticsEventsResultWithNulls,
    )


Event = Annotated[str, SchemaDoc("ACL or object group event name.")]


class ShowFedAclStatisticsEventsResult(TypedDict):
    """Counters by printed event name."""

    events: dict[Event, int]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) acl statistics events",
    doc_template="show platform software fed <mode> acl statistics events",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) acl statistics events",
    doc_template="show platform software fed switch <switch> acl statistics events",
)
class ShowFedAclStatisticsEventsParser(
    BaseParser[
        ShowFedAclStatisticsEventsResult, "ShowFedAclStatisticsEventsResultWithNulls"
    ]
):
    """Parse FED ACL event statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedAclStatisticsEventsResult:
        """Read FED ACL event statistics."""
        lines = Lines.from_rows(cli_lines(output))
        lines.expect("ACL statistics")
        events = lines.counts(r"([^:]+):\s*")
        lines.finish()
        if not events:
            raise ValueError("Missing ACL statistics")
        return {"events": events}
