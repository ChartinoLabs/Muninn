"""Parse IOS-XE 'show cef uid' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._command_output import command_body
from ._fields import cli_lines, counter_fields
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cef_uid import ShowCefUidResultWithNulls


class IdStats(TypedDict, total=False):
    """Unique ID allocation counters."""

    maximum: int
    free: int
    active: int
    pending_reuse_to: int
    total_generated: int
    total_reserved: int
    total_deleted: int


class GroupStats(TypedDict, total=False):
    """Group allocation counters."""

    maximum: int
    free: int
    active: int


class ClientKeyStats(TypedDict, total=False):
    """Client key and UID table sizes."""

    client_key_nodes: int
    uid_table_entries: int
    uid_table_config_size: int


class ShowCefUidResult(TypedDict):
    """CEF UID statistics by resource."""

    space: str
    ids: IdStats
    groups: NotRequired[GroupStats]
    client_key: NotRequired[ClientKeyStats]


_COMMON = {"Maximum": "maximum", "Free": "free", "Active": "active"}
_IDS = {
    **_COMMON,
    "Pending re-use TO": "pending_reuse_to",
    "Total Generated": "total_generated",
    "Total Reserved": "total_reserved",
    "Total Deleted": "total_deleted",
}
_CLIENT = {
    "Client Key nodes": "client_key_nodes",
    "UID Table Entries": "uid_table_entries",
    "UID Table config size": "uid_table_config_size",
}


@register(OS.CISCO_IOSXE, "show cef uid")
class ShowCefUidParser(BaseParser[ShowCefUidResult, "ShowCefUidResultWithNulls"]):
    """Read CEF ID, group, and client key statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowCefUidResult:
        """Read CEF ID, group, and client key statistics."""
        lines = Lines(command_body("\n".join(cli_lines(output)), r"sh(?:ow)? cef uid"))
        space = lines.expect(r"CEF Unique IDs Stats:\s+(.+)")[1]
        ids = []
        while row := lines.take(r"IDs (.+)"):
            ids.append(row[1])
        groups = []
        while row := lines.take(r"Groups (.+)"):
            groups.append(row[1])
        result = ShowCefUidResult(
            space=space, ids=cast(IdStats, counter_fields(ids, _IDS))
        )
        if groups:
            result["groups"] = cast(GroupStats, counter_fields(groups, _COMMON))
        if lines.take("CEF UID Client Key Stats"):
            result["client_key"] = cast(
                ClientKeyStats, counter_fields(list(lines.rows), _CLIENT)
            )
        else:
            lines.finish()
        return result
