"""Parse IOS-XE reflexive access list entries and their counters."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios._acl_common import AclParsedFields, parse_extended_ace_body
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

from ._routing import interface
from ._security import NUMBER, Lines, has_value
from .show_access_lists import AccessListName

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_access_lists_dump_reflexive import (
        ShowIpAccessListsDumpReflexiveResultWithNulls,
    )


class ReflexiveEntry(TypedDict):
    """Dynamic rule and the original flow in the reflection record."""

    action: str
    line: str
    parsed: AclParsedFields
    time_left: NotRequired[int]
    interface_num: NotRequired[int]
    interface: str
    direction: str
    sport: NotRequired[int]
    dport: NotRequired[int]
    type: str
    threshold_count: NotRequired[int]
    active: NotRequired[str]
    reflex_error_count: NotRequired[int]
    evaluate_error_count: NotRequired[int]


class ShowIpAccessListsDumpReflexiveResult(TypedDict):
    """Unnumbered entries in ACL order."""

    access_lists: dict[AccessListName, list[ReflexiveEntry]]


_COMMAND = r"show ip access-lists (?P<acl>[^\s|]+) dump-reflexive"
_HOST = rf"host {IPV4_ADDRESS} eq \S+"
_RULE = rf"((\S+) (\S+ {_HOST} {_HOST})) \(time left {NUMBER}\)"
_DETAILS = (
    rf"Name\s*:\s*(\S+)\s+Interface Num\s*:\s*{NUMBER} \(({INTERFACE_NAME})\)"
    rf"\s+Direction\s*:\s*(\S+)\s+sport/dport\s*:\s*{NUMBER}/{NUMBER}"
    rf"\s+Type\s*:\s*(\S+)\s+Threshold Count\s*:\s*{NUMBER}\s+Active\s*:\s*(.*)"
)


def _entry(lines: Lines) -> tuple[str, ReflexiveEntry]:
    rule = lines.expect(_RULE)
    row = lines.expect(_DETAILS)
    entry: ReflexiveEntry = {
        "action": rule[2],
        "line": rule[1],
        "parsed": parse_extended_ace_body(rule[3], ip_version=4),
        "interface": interface(row[3]),
        "direction": row[4],
        "type": row[7],
    }
    if row[2]:
        entry["interface_num"] = int(row[2])
    if row[5]:
        entry["sport"] = int(row[5])
    if row[6]:
        entry["dport"] = int(row[6])
    if rule[4]:
        entry["time_left"] = int(rule[4])
    if row[8]:
        entry["threshold_count"] = int(row[8])
    if has_value(row[9]):
        entry["active"] = row[9]
    if (count := lines.number(r"Reflex Error Count:\s*(.+)")) is not None:
        entry["reflex_error_count"] = count
    if (count := lines.number(r"Evaluate Error Count:\s*(.+)")) is not None:
        entry["evaluate_error_count"] = count
    return row[1], entry


@register(
    OS.CISCO_IOSXE, _COMMAND, doc_template="show ip access-lists <acl> dump-reflexive"
)
class ShowIpAccessListsDumpReflexiveParser(
    BaseParser[
        ShowIpAccessListsDumpReflexiveResult,
        "ShowIpAccessListsDumpReflexiveResultWithNulls",
    ]
):
    """Read reflexive ACL flow records."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpAccessListsDumpReflexiveResult:
        """Keep the ACL match and the original source and destination ports."""
        lines = Lines(output, _COMMAND)
        lines.expect(r"-+Reflexive ACL-+")
        lists: dict[str, list[ReflexiveEntry]] = {}
        while lines.rows:
            name, entry = _entry(lines)
            entries = lists.setdefault(name, [])
            if entry in entries:
                raise ValueError(f"Duplicate reflexive entry: {entry['line']}")
            entries.append(entry)
        if not lists:
            raise ValueError("Missing reflexive ACL entries")
        return {"access_lists": lists}
