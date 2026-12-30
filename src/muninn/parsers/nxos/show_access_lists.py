"""Parse NX-OS 'show access-lists' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._access_lists import AccessListName, acl_blocks
from muninn.parsers.nxos._cli import insert, placeholder
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import AddressFamily, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_access_lists import ShowAccessListsResultWithNulls


class MatchFields(TypedDict, total=False):
    """Addresses, port comparisons, and qualifiers in CLI order."""

    protocol: str
    source: str
    source_wildcard: str
    source_port: str
    destination: str
    destination_wildcard: str
    destination_port: str
    ether_type: str
    vlan: str
    tcp_flags: list[str]
    icmp_type: str
    cos: int
    established: bool
    log: bool
    precedence: str
    ttl: int


class AccessListEntry(TypedDict):
    """One rule or remark with its optional match counter."""

    action: str
    line: str
    parsed: NotRequired[MatchFields]
    remark: NotRequired[str]
    matches: NotRequired[int]


class AccessList(TypedDict):
    """One named or numbered access list."""

    statistics: NotRequired[str]
    entries: dict[SequenceNumber, AccessListEntry]


class ShowAccessListsResult(TypedDict):
    """Access lists by printed address family and name."""

    access_lists: dict[AddressFamily, dict[AccessListName, AccessList]]


_ADDRESS = (
    rf"(?:any|addrgroup \S+|{IPV4_ADDRESS}(?:/\d+)?|[\da-fA-F]*:[\da-fA-F:]+/\d+)"
)
_PORT = r"(?:(?:eq|neq) \S+|range \S+ \S+)"
_FLAG = r"(?:ack|psh|rst|fin|syn|urg)"
_IP_RULE = re.compile(
    rf"(?P<protocol>\S+)\s+(?P<source>{_ADDRESS})"
    rf"(?:\s+(?P<source_wildcard>{IPV4_ADDRESS}))?"
    rf"(?:\s+(?P<source_port>{_PORT}))?\s+(?P<destination>{_ADDRESS})"
    rf"(?:\s+(?P<destination_port>{_PORT}))?"
    rf"(?:\s+(?P<tcp_flags>{_FLAG}(?:\s+{_FLAG})*))?"
    # Prefer the common qualifiers below before consuming an ICMP type.
    r"(?:\s+(?P<icmp_type>\S+))??"
    r"(?:\s+(?P<established>established))?(?:\s+(?P<log>log))?"
    r"(?:\s+precedence (?P<precedence>\S+))?(?:\s+ttl (?P<ttl>\d+))?"
)
_MAC_RULE = re.compile(
    rf"(?P<source>any|{MAC_ADDRESS})(?:(?<!any)\s+(?P<source_wildcard>{MAC_ADDRESS}))?"
    rf"\s+(?P<destination>any|{MAC_ADDRESS})"
    rf"(?:\s+(?P<destination_wildcard>{MAC_ADDRESS}))?"
    r"(?:\s+(?:vlan (?P<vlan>\d+)|(?P<ether_type>\S+)))?"
    r"(?:\s+cos (?P<cos>\d+))?"
)


def _entry(row: str, family: str) -> tuple[str, AccessListEntry]:
    match = re.fullmatch(r"(\d+)\s+(\S+)\s+(.+?)(?:\s+\[match=(\S+)\])?", row)
    if not match:
        raise ValueError(f"Invalid access list entry: {row}")
    seq, action, body, count = match.groups()
    entry: AccessListEntry = {"action": action, "line": f"{action} {body}"}
    if count and not placeholder(count):
        if not count.isdecimal():
            raise ValueError(f"Invalid match count: {row}")
        entry["matches"] = int(count)
    if action == "remark":
        entry["remark"] = body
        return seq, entry
    pattern = _MAC_RULE if family == "MAC" else _IP_RULE
    if not (rule := pattern.fullmatch(body)):
        raise ValueError(f"Invalid ACL rule: {row}")
    entry["parsed"] = _match_fields(rule, row)
    return seq, entry


def _match_fields(rule: re.Match[str], row: str) -> MatchFields:
    fields = {k: v for k, v in rule.groupdict().items() if v is not None}
    for key in ("log", "established"):
        if key in fields:
            fields[key] = True
    for key in ("ttl", "cos"):
        if key in fields:
            fields[key] = int(fields[key])
    if "tcp_flags" in fields:
        if fields["protocol"] != "tcp":
            raise ValueError(f"Unexpected TCP flags: {row}")
        fields["tcp_flags"] = fields["tcp_flags"].split()
    if "icmp_type" in fields and fields["protocol"] != "icmp":
        raise ValueError(f"Unexpected ICMP type: {row}")
    return cast(MatchFields, fields)


@register(
    OS.CISCO_NXOS,
    r"show access-lists (?P<acl>(?!summary$)[^\s|]+)",
    doc_template="show access-lists <acl>",
)
@register(OS.CISCO_NXOS, "show access-lists")
class ShowAccessListsParser(
    BaseParser[ShowAccessListsResult, "ShowAccessListsResultWithNulls"]
):
    """Parse 'show access-lists'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowAccessListsResult:
        """Read the CLI output."""
        access_lists: dict[str, dict[str, AccessList]] = {}
        for family, name, rows in acl_blocks(output):
            acl: AccessList = {"entries": {}}
            insert(
                access_lists.setdefault(family, {}), name, acl, f"{family} ACL {name}"
            )
            for row in rows:
                if stats := re.fullmatch(r"statistics (\S+)", row):
                    if "statistics" in acl:
                        raise ValueError(f"Duplicate statistics: {row}")
                    acl["statistics"] = stats[1]
                else:
                    seq, entry = _entry(row, family)
                    insert(acl["entries"], seq, entry, row)
        return {"access_lists": access_lists}
