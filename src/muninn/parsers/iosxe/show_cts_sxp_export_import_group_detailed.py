"""Parse IOS-XE show cts sxp export-import-group <role> detailed output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import IP_ADDRESS, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_sxp_export_import_group_detailed import (
        ShowCtsSxpExportImportGroupDetailedResultWithNulls,
    )


GroupName = Annotated[str, SchemaDoc("Export-import group name.")]
ImportList = Annotated[str, SchemaDoc("Import list name.")]


class Group(TypedDict, total=False):
    """VRFs by import list and the group's peers."""

    import_lists: dict[ImportList, list[str]]
    peers: list[str]


class ShowCtsSxpExportImportGroupDetailedResult(TypedDict):
    """SXP export-import groups by name."""

    groups: dict[GroupName, Group]


@register(
    OS.CISCO_IOSXE,
    r"show cts sxp export-import-group (?P<role>[^\s|]+) detailed",
    doc_template="show cts sxp export-import-group <role> detailed",
)
class ShowCtsSxpExportImportGroupDetailedParser(
    BaseParser[
        ShowCtsSxpExportImportGroupDetailedResult,
        "ShowCtsSxpExportImportGroupDetailedResultWithNulls",
    ]
):
    """Parse show cts sxp export-import-group <role> detailed."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsSxpExportImportGroupDetailedResult:
        """Read show cts sxp export-import-group <role> detailed output."""
        lines = Lines.cts(output, r"show cts sxp export-import-group \S+ detailed")
        groups: dict[str, Group] = {}
        while lines.rows:
            header = lines.expect(r"Export-import-group:\s+(\S+)")
            group = Group()
            while row := lines.take(r"Import-list name:\s+(\S+)"):
                vrfs = []
                while vrf := lines.take(r"vrf (\S+)"):
                    vrfs.append(vrf[1])
                add(group.setdefault("import_lists", {}), row[1], vrfs, row[0])
            while peer := lines.take(rf"peer ({IP_ADDRESS})"):
                group.setdefault("peers", []).append(peer[1])
            add(groups, header[1], group, header[0])
        if not groups:
            raise ValueError("Missing SXP group")
        return {"groups": groups}
