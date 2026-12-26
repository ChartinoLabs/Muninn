"""Parse Cisco ASA ``show access-list``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_access_list import ShowAccessListResultWithNulls

AclName = Annotated[str, SchemaDoc("Access list name.")]
AceHash = Annotated[str, SchemaDoc("Hash printed after an expanded ACE.")]


class Ace(TypedDict):
    """Match conditions and counters for a rule or expansion."""

    type: str
    action: str
    protocol: NotRequired[str]
    source: str
    source_port: NotRequired[str]
    destination: NotRequired[str]
    destination_port: NotRequired[str]
    icmp_type: NotRequired[str]
    icmp_code: NotRequired[int]
    time_range: NotRequired[str]
    log: NotRequired[str]
    interval: NotRequired[int]
    inactive: NotRequired[bool]
    hit_count: NotRequired[int]
    status: NotRequired[str]
    hash: str


class AclLine(TypedDict, total=False):
    """A line holds a remark or a rule with optional object expansions."""

    remark: str
    rule: Ace
    expansions: dict[AceHash, Ace]


class AccessList(TypedDict):
    """Summary and numbered lines."""

    elements: NotRequired[int]
    name_hash: NotRequired[str]
    lines: dict[SequenceNumber, AclLine]


class ShowAccessListResult(TypedDict):
    """Access lists by name."""

    access_lists: dict[AclName, AccessList]


_HEADER = re.compile(r"access-list (\S+); (\d+) elements; name hash: (0x\w+)")
_LINE = re.compile(r"access-list (\S+) line (\d+) (.+)")
_OBJECT = r"object(?:-group)? \S+"
_ADDRESS = (
    rf"(?:any[46]?|{_OBJECT}|(?:host|fqdn) \S+(?: \((?!hitcnt=|inactive\))[^)]+\))?"
    rf"|interface \S+|range {IPV4_ADDRESS} {IPV4_ADDRESS}"
    rf"|{IPV4_ADDRESS} {IPV4_ADDRESS}|[\da-fA-F:]+/\d+)"
)
_PORT = r"(?:(?:eq|gt|lt) \S+|range [\w-]+ [\w-]+)"
_RULE = re.compile(
    rf"(?P<type>\S+) (?P<action>\S+) "
    rf"(?:(?P<protocol>{_OBJECT}|\S+) )?"
    rf"(?P<source>{_ADDRESS})"
    rf"(?: (?P<source_port>{_PORT})(?= {_ADDRESS}))?"
    rf"(?: (?P<destination>{_ADDRESS}))?"
    rf"(?: (?P<destination_port>{_PORT}|{_OBJECT}))?"
    r"(?: (?P<icmp_type>(?!log |inactive |time-range |\()\S+)(?: (?P<icmp_code>\d+))?)?"
    r"(?: time-range (?P<time_range>\S+))?"
    r"(?: log (?P<log>\S+)(?: interval (?P<interval>\d+))?)?"
    rf"(?: (?P<inactive>inactive))?(?: \(hitcnt=(?P<hit_count>{NUMBER})\))?"
    r"(?: \((?!hitcnt=)(?P<status>[^)]+)\))? (?P<hash>0x\w+)"
)


def _rule(body: str, line: str) -> Ace:
    m = _RULE.fullmatch(body)
    if (
        not m
        or (m["type"] == "extended" and not (m["protocol"] and m["destination"]))
        or (m["icmp_type"] and m["protocol"] != "icmp")
    ):
        raise ValueError(f"Invalid access list rule: {line}")
    values: dict[str, object] = {
        k: v for k, v in m.groupdict().items() if v is not None
    }
    for key in ("hit_count", "interval", "icmp_code"):
        if m[key] and is_unset(m[key]):
            del values[key]
        elif m[key]:
            values[key] = int(m[key])
    if m["inactive"]:
        values["inactive"] = True
    return cast(Ace, values)


def _add_line(acl: AccessList, number: str, body: str, line: str) -> None:
    lines = acl["lines"]
    if line[0].isspace():
        if number not in lines or "rule" not in lines[number]:
            raise ValueError(f"Expansion without a rule: {line}")
        rule = _rule(body, line)
        expansions = lines[number].setdefault("expansions", {})
        if rule["hash"] in expansions:
            raise ValueError(f"Repeated expansion: {line}")
        expansions[rule["hash"]] = rule
    elif number in lines:
        raise ValueError(f"Repeated ACL line: {line}")
    elif body.startswith("remark "):
        lines[number] = {"remark": body[7:]}
    else:
        lines[number] = {"rule": _rule(body, line)}


@register(OS.CISCO_ASA, "show access-list")
class ShowAccessListParser(
    BaseParser[ShowAccessListResult, "ShowAccessListResultWithNulls"]
):
    """Parser for Cisco ASA ``show access-list``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ACL})

    @classmethod
    def parse(cls, output: str) -> ShowAccessListResult:
        """Parse ``show access-list`` CLI output."""
        acls: dict[str, AccessList] = {}
        for line in cli_lines(output, aligned=True):
            if m := _HEADER.fullmatch(line):
                if m[1] in acls:
                    raise ValueError(f"Repeated ACL: {line}")
                acls[m[1]] = AccessList(elements=int(m[2]), name_hash=m[3], lines={})
            elif m := _LINE.fullmatch(line.strip()):
                acl = acls.setdefault(m[1], AccessList(lines={}))
                _add_line(acl, m[2], m[3], line)
            else:
                raise ValueError(f"Invalid access list row: {line}")
        if not acls or any(not acl["lines"] for acl in acls.values()):
            raise ValueError("Missing access list entries")
        return {"access_lists": acls}
