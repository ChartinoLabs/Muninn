"""Parse IOS-XE show radius server-group all output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines, is_reported
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_radius_server_group_all import (
        ShowRadiusServerGroupAllResultWithNulls,
    )

GroupName = Annotated[str, SchemaDoc("RADIUS server group name.")]
ServerName = Annotated[str, SchemaDoc("RADIUS server name.")]


class Transactions(TypedDict):
    """Transaction counts within this group."""

    authen: NotRequired[int]
    author: NotRequired[int]
    acct: NotRequired[int]


class RadiusServer(TypedDict):
    """RADIUS endpoint and its transaction data."""

    address: str
    auth_port: NotRequired[int]
    accounting_port: NotRequired[int]
    transactions: NotRequired[Transactions]
    server_auto_test_enabled: NotRequired[bool]
    keywrap_enabled: NotRequired[bool]


class ServerGroup(TypedDict):
    """Properties and servers of a RADIUS group."""

    sharecount: NotRequired[int]
    sg_unconfigured: NotRequired[bool]
    type: NotRequired[str]
    memlocks: NotRequired[int]
    servers: NotRequired[dict[ServerName, RadiusServer]]


class ShowRadiusServerGroupAllResult(TypedDict):
    """RADIUS groups by name."""

    server_groups: dict[GroupName, ServerGroup]


_SERVER = r"Server\(([\da-fA-F:.]+):([^,\s]+),([^,\s]+),([^,\s)]+)\) Transactions:"


def _number(row: re.Match[str], column: int) -> int | None:
    value = row[column]
    if not is_reported(value):
        return None
    if not value.isdecimal():
        raise ValueError(f"Invalid number: {row[0]}")
    return int(value)


def _flag(row: re.Match[str], column: int = 1) -> bool | None:
    value = row[column].upper()
    if not is_reported(value):
        return None
    if value not in {"TRUE", "FALSE"}:
        raise ValueError(f"Invalid flag: {row[0]}")
    return value == "TRUE"


def _transactions(row: re.Match[str]) -> Transactions:
    counts = Transactions()
    if (n := _number(row, 1)) is not None:
        counts["authen"] = n
    if (n := _number(row, 2)) is not None:
        counts["author"] = n
    if (n := _number(row, 3)) is not None:
        counts["acct"] = n
    return counts


def _server(lines: Lines, row: re.Match[str]) -> RadiusServer:
    server = RadiusServer(address=row[1])
    if (n := _number(row, 2)) is not None:
        server["auth_port"] = n
    if (n := _number(row, 3)) is not None:
        server["accounting_port"] = n
    if counts := lines.take(r"Authen:\s*(\S+)\s+Author:\s*(\S+)\s+Acct:\s*(\S+)"):
        server["transactions"] = _transactions(counts)
    if auto := lines.take(r"Server_auto_test_enabled:\s*(.+)"):
        if (enabled := _flag(auto)) is not None:
            server["server_auto_test_enabled"] = enabled
    if wrap := lines.take(r"Keywrap enabled:\s*(.+)"):
        if (enabled := _flag(wrap)) is not None:
            server["keywrap_enabled"] = enabled
    return server


def _group(lines: Lines) -> ServerGroup:
    group = ServerGroup()
    if share := lines.take(r"Sharecount\s*=\s*(\S+)\s+sg_unconfigured\s*=\s*(.+)"):
        if (n := _number(share, 1)) is not None:
            group["sharecount"] = n
        if (flag := _flag(share, 2)) is not None:
            group["sg_unconfigured"] = flag
    if kind := lines.take(r"Type\s*=\s*(\S+)\s+Memlocks\s*=\s*(.+)"):
        if is_reported(kind[1]):
            group["type"] = kind[1]
        if (n := _number(kind, 2)) is not None:
            group["memlocks"] = n
    while row := lines.take(_SERVER):
        servers = group.setdefault("servers", {})
        if row[4] in servers:
            raise ValueError(f"Duplicate RADIUS server: {row[0]}")
        servers[row[4]] = _server(lines, row)
    if not group:
        raise ValueError(f"Expected RADIUS group data, got: {lines.next_line}")
    return group


@register(OS.CISCO_IOSXE, "show radius server-group all")
class ShowRadiusServerGroupAllParser(
    BaseParser[
        ShowRadiusServerGroupAllResult, "ShowRadiusServerGroupAllResultWithNulls"
    ]
):
    """Parse show radius server-group all on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> ShowRadiusServerGroupAllResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        result = ShowRadiusServerGroupAllResult(server_groups={})
        while lines.next_line:
            row = lines.expect(r"Server group (\S+)")
            if row[1] in result["server_groups"]:
                raise ValueError(f"Duplicate RADIUS group: {row[0]}")
            result["server_groups"][row[1]] = _group(lines)
        return result
