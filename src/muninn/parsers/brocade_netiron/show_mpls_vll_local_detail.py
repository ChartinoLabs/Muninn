"""Parse Brocade NetIron 'show mpls vll-local detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.brocade_netiron._netiron_fields import (
    blocks,
    cells,
    insert,
    lines,
    match,
)
from muninn.parsers.brocade_netiron._vll import Endpoint, VllName, endpoint
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.brocade_netiron.show_mpls_vll_local_detail import (
        ShowMplsVllLocalDetailResultWithNulls,
    )


EndpointId = Annotated[str, SchemaDoc("Local VLL endpoint number.")]


class LocalVll(TypedDict):
    """Local VLL state and numbered attachments."""

    vll_id: int
    ifl_id: NotRequired[int]
    state: NotRequired[str]
    endpoints: NotRequired[dict[EndpointId, Endpoint]]
    extended_counters: NotRequired[str]


class ShowMplsVllLocalDetailResult(TypedDict):
    """Local virtual leased lines by name."""

    vlls: dict[VllName, LocalVll]


def _local(header: re.Match[str], rows: list[str]) -> LocalVll:
    if not rows:
        raise ValueError(f"Missing VLL state: {header[0]}")
    state = match(r"State:\s+(.+)", rows.pop(0))
    entry = LocalVll(vll_id=int(header[2]))
    if populated(state[1]):
        entry["state"] = state[1]
    cast(dict, entry).update(
        cells(header[0], ("ifl_id",), (header[3],), numbers=("ifl_id",))
    )
    if rows and (extended := re.fullmatch(r"Extended Counters:\s+(.+)", rows[-1])):
        if populated(extended[1]):
            entry["extended_counters"] = extended[1]
        rows.pop()
    if not rows:
        return entry
    entry["endpoints"] = {}
    for label, data in blocks(rows, r"End-point (\d+):\s+(.+)"):
        attachment = endpoint(label[2])
        if len(data) > 1:
            raise ValueError(f"Unexpected endpoint details: {data}")
        if data:
            cos = match(r"COS:\s+(\S+)", data[0])
            cast(dict, attachment).update(
                cells(data[0], ("cos",), cos.groups(), numbers=("cos",))
            )
        insert(entry["endpoints"], label[1], attachment, label[0])
    return entry


@register(OS.BROCADE_NETIRON, "show mpls vll-local detail")
class ShowMplsVllLocalDetailParser(
    BaseParser[ShowMplsVllLocalDetailResult, "ShowMplsVllLocalDetailResultWithNulls"]
):
    """Parse 'show mpls vll-local detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS, ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowMplsVllLocalDetailResult:
        """Parse the output of 'show mpls vll-local detail'."""
        vlls: dict[str, LocalVll] = {}
        for header, rows in blocks(
            lines(output, cls.command), r"(?i:VLL) (.+) VLL-ID (\d+) IFL-ID (\S+)"
        ):
            insert(vlls, header[1], _local(header, rows), header[0])
        return {"vlls": vlls}
