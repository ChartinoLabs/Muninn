"""Parse IOS-XR show segment-routing srv6 sid."""

import re
from ipaddress import IPv6Address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_segment_routing_srv6_sid import SidTableWithNulls

LocatorName = Annotated[str, SchemaDoc("SRv6 locator name.")]
SidAddress = Annotated[str, SchemaDoc("SRv6 segment identifier.")]


class Sid(TypedDict):
    """Local SID properties."""

    behavior: str
    context: NotRequired[str]
    owner: NotRequired[str]
    state: str
    rewrite: str


class SidTable(TypedDict, total=False):
    """Locator sections or one unsectioned table."""

    locators: dict[LocatorName, dict[SidAddress, Sid]]
    sids: dict[SidAddress, Sid]


def _sid(columns: str) -> Sid:
    behavior, context, owner, state, rw = re.split(r"\s{2,}", columns)
    entry = Sid(behavior=behavior, state=state, rewrite=rw)
    if context.lower() not in {"-", "n/a", "none"}:
        entry["context"] = context
    if owner.lower() not in {"-", "n/a", "none"}:
        entry["owner"] = owner
    return entry


@register(
    OS.CISCO_IOSXR,
    r"show segment-routing srv6(?: locator (?P<locator>\S+))? sid",
    doc_template="show segment-routing srv6 [locator <locator>] sid",
)
class ShowSegmentRoutingSrv6SidParser(BaseParser[SidTable, "SidTableWithNulls"]):
    """Parse segment-routing srv6 sid output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> SidTable:
        """Return structured segment-routing srv6 sid data."""
        result = SidTable()
        rows: dict[str, Sid] = {}
        header = False
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("*** Locator:"):
                m = re.fullmatch(r"\*\*\* Locator: '([^']+)' \*\*\*", line)
                if not m or m[1] in result.setdefault("locators", {}):
                    raise ValueError("Invalid or duplicate SID locator")
                rows = result["locators"][m[1]] = {}
            elif line.split() == ["SID", "Behavior", "Context", "Owner", "State", "RW"]:
                header = True
                if not result:
                    result["sids"] = rows
            elif header and re.match(
                r"[\da-fA-F]*:[\da-fA-F]*:[\da-fA-F:]+(?:\s|$)", line
            ):
                sid = line.split(maxsplit=1)[0]
                if "::" not in sid and sid.count(":") != 7:
                    continue
                IPv6Address(sid)
                _, columns = line.split(maxsplit=1)
                if sid in rows:
                    raise ValueError("Duplicate SID")
                rows[sid] = _sid(columns)
        if not header:
            raise ValueError("Missing SRv6 SID table")
        return result
