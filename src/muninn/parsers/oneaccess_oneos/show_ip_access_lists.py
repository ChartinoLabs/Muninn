"""Parse OneAccess OneOS 'show ip access-lists' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    blocks,
    cells,
    insert,
    lines,
    port,
    require,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_ip_access_lists import (
        ShowIpAccessListsResultWithNulls,
    )

Direction = Annotated[str, SchemaDoc("Traffic direction.")]
ListName = Annotated[str, SchemaDoc("IP access list name.")]


class Rule(TypedDict):
    """One access rule and its match counter."""

    action: str
    protocol: NotRequired[str]
    protocol_number: NotRequired[int]
    source: str
    source_wildcard: NotRequired[str]
    destination: NotRequired[str]
    destination_wildcard: NotRequired[str]
    operator: NotRequired[str]
    destination_port: NotRequired[str]
    log: NotRequired[bool]
    matches: NotRequired[int]


class AccessList(TypedDict):
    """Numbered entries or unnumbered rules in display order."""

    type: str
    entries: NotRequired[dict[SequenceNumber, Rule]]
    rules: NotRequired[list[Rule]]


class ShowIpAccessListsResult(TypedDict):
    """Interface bindings and numbered or ordered IP filter rules."""

    interfaces: NotRequired[dict[InterfaceName, dict[Direction, str]]]
    access_lists: dict[ListName, AccessList]


_FOOTER = (
    "For info on ACLs used by IPSEC, please refer to "
    "show crypto acl [detail <name>] command."
)
_ADDRESS = rf"(?:(any|host {IPV4_ADDRESS})|({IPV4_ADDRESS}) ({IPV4_ADDRESS}))"
_RULE = (
    rf"(\S+) (?:(?!any |host |{IPV4_ADDRESS} )(\S+) (?:(\d+) )?)?"
    rf"{_ADDRESS}(?: {_ADDRESS})?(?: (?:(eq) )?((?!log )\S+))?"
    r"(?: (log))? \((\S+) match(?:es)?\)"
)
_KEYS = (
    "action",
    "protocol",
    "protocol_number",
    "source",
    "source_wildcard",
    "destination",
    "destination_wildcard",
    "operator",
    "destination_port",
    "log",
    "matches",
)


def _rule(row: str) -> Rule:
    # Keep the sequence number in any diagnostic about a numbered entry.
    match = require(r"(?:\d+\s+)?" + _RULE, row)
    action, proto, number, src, ip, mask, dst, dip, dmask, op, dport, log, hits = (
        match.groups()
    )
    values = (
        action,
        proto,
        number,
        src or ip,
        mask,
        dst or dip,
        dmask,
        op,
        dport,
        log,
        hits,
    )
    rule = cells(
        row, _KEYS, values, {"protocol_number": int, "log": bool, "matches": int}
    )
    return cast(Rule, rule)


@register(OS.ONEACCESS_ONEOS, "show ip access-lists")
class ShowIpAccessListsParser(
    BaseParser[ShowIpAccessListsResult, "ShowIpAccessListsResultWithNulls"]
):
    """Parse 'show ip access-lists'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ACL, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpAccessListsResult:
        """Read interface bindings and numbered or ordered IP filter rules."""
        rows = lines(output, cls.command)
        result = ShowIpAccessListsResult(access_lists={})
        while rows and rows[0].startswith("interface "):
            row = rows.pop(0)
            m = require(r"interface (.+), (\S+) IP access list (\S+)", row)
            insert(
                result.setdefault("interfaces", {}).setdefault(port(m[1]), {}),
                m[2],
                m[3],
                row,
            )
        if _FOOTER in rows:
            if rows[-1] != _FOOTER:
                raise ValueError(f"Unexpected ACL trailer: {rows[-1]}")
            rows.pop()
        for head, body in blocks(rows, r"(ip access-list|IP access list) (\S+) (\S+)"):
            entry = AccessList(type=head[2])
            if head[1] == "ip access-list":
                entry["entries"] = {}
                for row in body:
                    m = require(r"(\d+)\s+(.+)", row)
                    insert(entry["entries"], m[1], _rule(row), row)
            else:
                entry["rules"] = [_rule(row) for row in body]
            insert(result["access_lists"], head[3], entry, head[0])
        return result
