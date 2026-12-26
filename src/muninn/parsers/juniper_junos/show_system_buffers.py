"""Parse Junos 'show system buffers' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._output import (
    insert,
    match_row,
    output_lines,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_system_buffers import (
        ShowSystemBuffersResultWithNulls,
    )


PageSize = Annotated[str, SchemaDoc("Jumbo cluster page size including the k suffix.")]
Pool = Annotated[str, SchemaDoc("Buffer pool named in the requests column.")]


class PoolUsage(TypedDict):
    """Buffer allocation counts in printed order."""

    current: NotRequired[int]
    cache: NotRequired[int]
    total: NotRequired[int]
    max: NotRequired[int]


class ShowSystemBuffersResult(TypedDict):
    """Buffer allocations and request counters."""

    mbufs: NotRequired[PoolUsage]
    mbuf_clusters: NotRequired[PoolUsage]
    secondary_zone_mbuf_clusters: NotRequired[PoolUsage]
    jumbo_clusters: NotRequired[dict[PageSize, PoolUsage]]
    network_allocated_kb: NotRequired[PoolUsage]
    mbuf_requests_denied: NotRequired[dict[Pool, int]]
    jumbo_cluster_requests_denied: NotRequired[dict[PageSize, int]]
    sfbuf_requests_denied: NotRequired[int]
    sfbuf_requests_delayed: NotRequired[int]
    sendfile_io_requests: NotRequired[int]


_POOLS = {
    "mbufs in use": "mbufs",
    "mbuf clusters in use": "mbuf_clusters",
    "mbuf+clusters out of packet secondary zone in use": "secondary_zone_mbuf_clusters",
    "bytes allocated to network": "network_allocated_kb",
    "requests for mbufs denied": "mbuf_requests_denied",
    "requests for jumbo clusters denied": "jumbo_cluster_requests_denied",
}
_REQUESTS = {
    "requests for sfbufs denied": "sfbuf_requests_denied",
    "requests for sfbufs delayed": "sfbuf_requests_delayed",
    "requests for I/O initiated by sendfile": "sendfile_io_requests",
}
_POOL_ROW = re.compile(r"(\S+)\s+(.+)\s+\(([^()]+)\)")


def _columns(values: str, names: str, label: str, line: str) -> dict[str, int]:
    columns = names.split("/")
    tokens = re.sub("n/a", "-", values, flags=re.I).split("/")
    unit = "K" if label == "bytes allocated to network" else ""
    if len(columns) != len(tokens) or len(set(columns)) != len(columns):
        raise ValueError(f"Invalid buffer columns: {line}")
    if not all(
        re.fullmatch(rf"\d+{unit}", token) or not populated(token.removesuffix(unit))
        for token in tokens
    ):
        raise ValueError(f"Invalid buffer counts: {line}")
    if label.endswith("in use") or unit:
        if names not in {
            "current/cache",
            "current/cache/total",
            "current/cache/total/max",
        }:
            raise ValueError(f"Unexpected buffer columns: {line}")
    return {
        name: int(token.removesuffix(unit))
        for name, token in zip(columns, tokens, strict=True)
        if populated(token.removesuffix(unit))
    }


@register(OS.JUNIPER_JUNOS, "show system buffers no-forwarding")
@register(OS.JUNIPER_JUNOS, "show system buffers")
class ShowSystemBuffersParser(
    BaseParser[ShowSystemBuffersResult, "ShowSystemBuffersResultWithNulls"]
):
    """Parse Junos buffer and cluster utilization."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSystemBuffersResult:
        """Associate slash-separated counts with the corresponding column labels."""
        result: dict[str, object] = {}
        jumbo: dict[str, dict[str, int]] = {}
        for line in output_lines(output, r"show system buffers(?: no-forwarding)?"):
            count, _, request = line.partition(" ")
            if request in _REQUESTS:
                if populated(count):
                    if not count.isdecimal():
                        raise ValueError(f"Invalid buffer count: {line}")
                    insert(result, _REQUESTS[request], int(count), line)
                continue
            values, label, names = match_row(_POOL_ROW, line).groups()
            columns = _columns(values, names, label, line)
            if size := re.fullmatch(
                r"(\d+k) \(page size\) jumbo clusters in use", label
            ):
                insert(jumbo, size[1], columns, line)
                result["jumbo_clusters"] = jumbo
            elif label in _POOLS:
                insert(result, _POOLS[label], columns, line)
            else:
                raise ValueError(f"Unexpected buffer pool: {line}")
        if not result:
            raise ValueError("Missing buffer data")
        return cast(ShowSystemBuffersResult, result)
