"""Parse IOS-XE show lisp prefix-list output."""

import re
from ipaddress import ip_network
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_ip_prefix_list import PrefixListName
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._security import IP_ADDRESS, Lines
from muninn.registry import register
from muninn.schema import AddressFamily, Prefix, SchemaDoc
from muninn.tags import ParserTag

from ._lisp_multihoming import address
from ._lisp_reports import NAME
from ._lisp_tables import InstanceId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_prefix_list import (
        ShowLispPrefixListResultWithNulls,
    )

LispId = Annotated[str, SchemaDoc("Router LISP ID.")]
UserRole = Annotated[str, SchemaDoc("Prefix list user role, such as ITR Map Resolver.")]


class Users(TypedDict, total=False):
    """Retain repeated user addresses and roles with no address."""

    addresses: dict[UserRole, list[str]]
    imports: list[str]


class PrefixEntry(TypedDict, total=False):
    """Sources and verification of one prefix."""

    sources: list[str]
    publications_sourcing_entry: int
    first_added: str
    last_verified_by: str
    last_verified: str


class PrefixList(TypedDict):
    """List users, reported count, and entries."""

    count: NotRequired[int]
    users: NotRequired[Users]
    instances: NotRequired[dict[InstanceId, dict[AddressFamily, Users]]]
    entries: NotRequired[dict[Prefix, PrefixEntry]]


class ShowLispPrefixListResult(TypedDict):
    """Prefix lists by router LISP ID and name."""

    routers: dict[LispId, dict[PrefixListName, PrefixList]]


def _users(lines: Lines, info: PrefixList) -> None:
    while lines.next_line and not lines.next_line.startswith(
        ("Entries:", "Prefix List:", "===", "LISP Prefix List information")
    ):
        line = lines.next_line
        if line.split(maxsplit=1)[0] == "IID":
            row = lines.expect(r"IID\s+(\d+)\s+(\S+)\s+(.+)")
            families = info.setdefault("instances", {}).setdefault(row[1], {})
            users = families.setdefault(row[2], Users())
            role = row[3]
        else:
            users = info.setdefault("users", Users())
            role = lines.rows.popleft()
        if match := re.fullmatch(rf"(.+?)\s+({IP_ADDRESS})", role):
            users.setdefault("addresses", {}).setdefault(match[1], []).append(
                address(match[2], line)
            )
        elif role in {"Route Import", "Import Publication", "Import"}:
            users.setdefault("imports", []).append(role)
        else:
            raise ValueError(f"Invalid prefix list user: {line}")


def _entry(lines: Lines) -> PrefixEntry:
    entry = PrefixEntry()
    if sources := lines.value(r"Sources:\s+(.+)"):
        values = [
            s.strip() for s in sources.split(",") if not is_placeholder(s.strip())
        ]
        if values:
            entry["sources"] = values
    count = lines.number(r"Number of publications sourcing this entry:\s+(.+)")
    if count is not None:
        entry["publications_sourcing_entry"] = count
    if row := lines.take(r"First added: (.+), last verified: by (.+), (.+)"):
        if not is_placeholder(row[1]):
            entry["first_added"] = row[1]
        if not is_placeholder(row[2]):
            entry["last_verified_by"] = row[2]
        if not is_placeholder(row[3]):
            entry["last_verified"] = row[3]
    if not entry:
        raise ValueError(f"Missing prefix details: {lines.next_line}")
    return entry


def _prefix_list(lines: Lines) -> PrefixList:
    row = lines.expect(rf"Number of entries:\s+({NUMBER})")
    info = PrefixList()
    if row[1].isdecimal():
        info["count"] = int(row[1])
    if lines.take("Users:"):
        _users(lines, info)
    if lines.take("Entries:"):
        while prefix := lines.take(r"(\S+/\d+)"):
            ip_network(prefix[1], strict=False)
            add(info.setdefault("entries", {}), prefix[1], _entry(lines), prefix[0])
    if info.get("count") == 0:
        info.setdefault("entries", {})
    if "entries" not in info and (info.get("count") or not info):
        raise ValueError(f"Missing prefix entries: {lines.next_line or row[0]}")
    return info


@register(
    OS.CISCO_IOSXE,
    rf"show lisp (?P<lisp_id>\d+|all) prefix-list (?P<prefix_list_name>{NAME})",
    doc_template="show lisp <lisp-id> prefix-list <prefix-list-name>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp (?P<lisp_id>\d+|all) prefix-list",
    doc_template="show lisp <lisp-id> prefix-list",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp prefix-list (?P<prefix_list_name>{NAME})",
    doc_template="show lisp prefix-list <prefix-list-name>",
)
@register(OS.CISCO_IOSXE, "show lisp prefix-list")
class ShowLispPrefixListParser(
    BaseParser[ShowLispPrefixListResult, "ShowLispPrefixListResultWithNulls"]
):
    """Parse show lisp prefix-list."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispPrefixListResult:
        """Read both direct and per-router prefix list reports."""
        lines = Lines(output, r"show lisp (?:(?:\d+|all) )?prefix-list(?: \S+)?")
        result = ShowLispPrefixListResult(routers={})
        while lines.next_line:
            router = None
            if lines.take("=+"):
                router = lines.expect(r"Output for router lisp (\d+)")[1]
                lines.expect("=+")
            header = lines.expect(r"LISP Prefix List information for router lisp (\d+)")
            if router and router != header[1]:
                raise ValueError(f"Conflicting router ID: {header[0]}")
            lists: dict[str, PrefixList] = {}
            while row := lines.take(r"Prefix List:\s+(\S+)"):
                add(lists, row[1], _prefix_list(lines), row[0])
            if not lists:
                raise ValueError(f"Missing prefix list: {lines.next_line}")
            add(result["routers"], header[1], lists, header[0])
        return result
