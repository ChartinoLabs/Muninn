"""Parse IOS-XR show rib tables."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rib_tables import ResultWithNulls

TableName = Annotated[str, SchemaDoc("Routing table name.")]
Safi = Annotated[str, SchemaDoc("Subsequent address family, such as `uni` or `multi`.")]


class Table(TypedDict):
    """One SAFI in a VRF table."""

    table_id: str
    prefix_limit: int
    prefix_count: int
    version: int
    prefix_limit_notified: str
    forward_referenced: str
    deleted: str
    converged: str


class Result(TypedDict):
    """VRFs by table name and SAFI."""

    vrfs: dict[VrfName, dict[TableName, dict[Safi, Table]]]


@register(OS.CISCO_IOSXR, "show rib tables")
class ShowRibTablesParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rib tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        vrfs: dict[str, dict[str, dict[str, Table]]] = {}
        header = False
        pending = ""
        for line in map(str.strip, output.splitlines()):
            if line.startswith("VRF/Table"):
                header = True
            elif header and re.fullmatch(r"[^/\s]+(?: [^/\s]+)*/[^/\s#]+", line):
                if pending:
                    raise ValueError(line)
                pending = line
            elif header and (
                (pending and re.match(r"\S+\s+0x[\da-fA-F]+\s", line))
                or (
                    re.match(r"[^/\s]+(?: [^/\s]+)*/[^/\s]+\s+\S+\s+", line)
                    and "#" not in line
                )
            ):
                if pending:
                    line = pending + " " + line
                    pending = ""
                name, safi, tid, limit, count, version, n, f, d, c = line.rsplit(
                    maxsplit=9
                )
                vrf, table = name.split("/", 1)
                if " " in table:
                    raise ValueError(line)
                tables = vrfs.setdefault(vrf, {}).setdefault(table, {})
                if safi in tables:
                    raise ValueError(line)
                tables[safi] = Table(
                    table_id=tid,
                    prefix_limit=int(limit),
                    prefix_count=int(count),
                    version=int(version),
                    prefix_limit_notified=n,
                    forward_referenced=f,
                    deleted=d,
                    converged=c,
                )
        if pending or not header:
            raise ValueError("Incomplete RIB table")
        return {"vrfs": vrfs}
