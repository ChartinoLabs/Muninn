"""Parse NX-OS 'show access-lists summary' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._access_lists import AccessListName, acl_blocks
from muninn.parsers.nxos._cli import insert, placeholder
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_access_lists_summary import (
        ShowAccessListsSummaryResultWithNulls,
    )

Direction = Annotated[str, SchemaDoc("Direction of the ACL on this interface.")]


class Attachment(TypedDict):
    """One direction of a configured or active ACL."""

    direction: str
    type: NotRequired[str]


class AccessListSummary(TypedDict, total=False):
    """Entry count, settings, and interface bindings for one ACL."""

    statistics: str
    fragments: str
    total_aces_configured: int
    configured_on_interfaces: dict[InterfaceName, dict[Direction, Attachment]]
    active_on_interfaces: dict[InterfaceName, dict[Direction, Attachment]]


class ShowAccessListsSummaryResult(TypedDict):
    """Summaries by printed address family and name."""

    access_lists: dict[AddressFamily, dict[AccessListName, AccessListSummary]]


def _attach(table: dict[str, dict[str, Attachment]], row: str) -> None:
    match = re.fullmatch(r"(\S+)\s+-\s+(\S+)(?:\s+\((.+)\))?", row)
    if not match:
        raise ValueError(f"Invalid ACL attachment: {row}")
    name = canonical_interface_name(match[1], os=OS.CISCO_NXOS)
    entry: Attachment = {"direction": match[2]}
    if match[3]:
        entry["type"] = match[3]
    insert(table.setdefault(name, {}), match[2], entry, row)


def _summary(rows: list[str]) -> AccessListSummary:
    data: dict[str, object] = {}
    table: dict[str, dict[str, Attachment]] | None = None
    for row in rows:
        if match := re.fullmatch(r"(Statistics|fragments) (\S+)", row):
            insert(data, match[1].lower(), match[2], row)
        elif count := re.fullmatch(r"Total ACEs Configured:\s*(\S+)", row):
            if not placeholder(count[1]):
                if not count[1].isdecimal():
                    raise ValueError(f"Invalid ACE count: {row}")
                insert(data, "total_aces_configured", int(count[1]), row)
        elif row in {"Configured on interfaces:", "Active on interfaces:"}:
            table = {}
            insert(data, row[:-1].lower().replace(" ", "_"), table, row)
        elif table is not None:
            _attach(table, row)
        else:
            raise ValueError(f"Unexpected ACL summary row: {row}")
    return cast(AccessListSummary, data)


@register(OS.CISCO_NXOS, "show access-lists summary")
class ShowAccessListsSummaryParser(
    BaseParser[ShowAccessListsSummaryResult, "ShowAccessListsSummaryResultWithNulls"]
):
    """Parse 'show access-lists summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowAccessListsSummaryResult:
        """Read the CLI output."""
        access_lists: dict[str, dict[str, AccessListSummary]] = {}
        for family, name, rows in acl_blocks(output):
            summary = _summary(rows)
            if not summary:
                raise ValueError(f"Missing summary for {family} ACL {name}")
            insert(
                access_lists.setdefault(family, {}),
                name,
                summary,
                f"{family} ACL {name}",
            )
        return {"access_lists": access_lists}
