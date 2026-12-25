"""Parse show sdwan policy access-list-associations on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._sdwan_tables import cells, missing, table

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_policy_access_list_associations import (
        ShowSdwanPolicyAccessListAssociationsResultWithNulls,
    )


AccessList = Annotated[str, SchemaDoc("Access list name.")]


class ShowSdwanPolicyAccessListAssociationsResult(TypedDict):
    """Interface directions grouped by access list and interface."""

    access_lists: dict[AccessList, dict[InterfaceName, list[str]]]


@register(OS.CISCO_IOSXE, "show sdwan policy ipv6 access-list-associations")
@register(OS.CISCO_IOSXE, "show sdwan policy access-list-associations")
class ShowSdwanPolicyAccessListAssociationsParser(
    BaseParser[
        ShowSdwanPolicyAccessListAssociationsResult,
        "ShowSdwanPolicyAccessListAssociationsResultWithNulls",
    ]
):
    """Parse show sdwan policy access-list-associations output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN, ParserTag.ACL})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanPolicyAccessListAssociationsResult:
        """Read the CLI records and reject unexpected rows."""
        header, rows = table(output, "NAME INTERFACE NAME DIRECTION")
        result = ShowSdwanPolicyAccessListAssociationsResult(access_lists={})
        name = None
        while rows:
            line = rows.popleft()
            acl, port, direction = cells(line, header)
            name = acl or name
            if name is None or not INTERFACE_NAME_RE.fullmatch(port):
                raise ValueError(f"Invalid access list association: {line}")
            interface = canonical_interface_name(port, os=OS.CISCO_IOSXE)
            directions = (
                result["access_lists"].setdefault(name, {}).setdefault(interface, [])
            )
            if missing(direction):
                continue
            if direction in directions:
                raise ValueError(f"Duplicate association: {line}")
            directions.append(direction)
        return result
