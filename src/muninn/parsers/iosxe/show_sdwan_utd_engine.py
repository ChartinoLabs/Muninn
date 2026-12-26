"""Parse IOS-XE UTD engine health and instance status."""

from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import CELL, add, cli_lines, is_placeholder, sparse_row
from ._sdwan import read_heading, read_properties, read_row
from ._sdwan_tables import unquote

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_utd_engine import (
        ShowSdwanUtdEngineResultWithNulls,
    )


InstanceId = Annotated[str, SchemaDoc("UTD engine instance ID.")]


class Instance(TypedDict):
    """Status of one engine instance."""

    running: NotRequired[bool | str]
    status: NotRequired[str]
    reason: NotRequired[str]


class ShowSdwanUtdEngineResult(TypedDict):
    """Engine properties and optional instance table."""

    version: NotRequired[str]
    profile: NotRequired[str]
    status: NotRequired[str]
    reason: NotRequired[str]
    memory_usage: NotRequired[float]
    memory_status: NotRequired[str]
    instances: NotRequired[dict[InstanceId, Instance]]


_FORMATS = {
    "version": "token",
    "profile": "token",
    "status": "token",
    "reason": "text",
    "memory-usage": "decimal",
    "memory-status": "token",
}


def _instances(rows: deque[str]) -> dict[str, Instance]:
    heading = read_heading(rows, "ID RUNNING STATUS REASON")
    gaps = tuple(heading.index(label) - 1 for label in ("RUNNING", "STATUS", "REASON"))
    instances: dict[str, Instance] = {}
    while rows:
        rows[0] = sparse_row(rows[0], gaps)
        row = read_row(rows, rf"(\d+)\s+({CELL})\s+({CELL})(?:\s+(.+))?")
        entry = Instance()
        if not is_placeholder(row[2]):
            entry["running"] = {"true": True, "false": False}.get(
                row[2].lower(), row[2]
            )
        if not is_placeholder(row[3]):
            entry["status"] = row[3]
        reason = unquote(row[4] or "")
        if not is_placeholder(reason):
            entry["reason"] = reason
        add(instances, row[1], entry, row[0])
    return instances


@register(OS.CISCO_IOSXE, "show sdwan utd engine")
class ShowSdwanUtdEngineParser(
    BaseParser[ShowSdwanUtdEngineResult, "ShowSdwanUtdEngineResultWithNulls"]
):
    """Parse UTD engine health and instance status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SDWAN, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSdwanUtdEngineResult:
        """Preserve health labels and omit empty quoted reasons."""
        rows = deque(cli_lines(output))
        properties: deque[str] = deque()
        while rows and rows[0].startswith("utd-oper-data"):
            row = read_row(rows, r"utd-oper-data\s+utd-engine-status\s+(\S+\s+.+)")
            properties.append(row[1])
        result = cast(ShowSdwanUtdEngineResult, read_properties(properties, _FORMATS))
        if properties:
            raise ValueError(f"Unexpected UTD engine property: {properties[0]}")
        if "reason" in result:
            reason = unquote(result["reason"])
            if is_placeholder(reason):
                del result["reason"]
            else:
                result["reason"] = reason
        if rows:
            result["instances"] = _instances(rows)
        if not result:
            raise ValueError("No UTD engine data")
        return result
