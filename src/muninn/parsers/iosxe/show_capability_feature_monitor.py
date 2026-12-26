"""Parse show capability feature monitor <target> on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_capability_feature_monitor import (
        ShowCapabilityFeatureMonitorResultWithNulls,
    )

Feature = Annotated[str, SchemaDoc("ERSPAN capability name.")]


class ShowCapabilityFeatureMonitorResult(TypedDict):
    """ERSPAN session support, counts, header types, and filters."""

    session: str
    supported: bool
    maximum_sessions: NotRequired[int]
    rx_sessions: NotRequired[int]
    tx_sessions: NotRequired[int]
    header_types: NotRequired[list[str]]
    features: NotRequired[dict[Feature, bool]]


def _supported(row: re.Match[str]) -> bool:
    if row[2].upper() not in {"TRUE", "FALSE"}:
        raise ValueError(f"Invalid support flag: {row[0]}")
    return row[2].upper() == "TRUE"


@register(
    OS.CISCO_IOSXE,
    r"show capability feature monitor (?P<target>[^\s|]+)",
    doc_template="show capability feature monitor <target>",
)
class ShowCapabilityFeatureMonitorParser(
    BaseParser[
        ShowCapabilityFeatureMonitorResult,
        "ShowCapabilityFeatureMonitorResultWithNulls",
    ]
):
    """Parse show capability feature monitor <target> on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SWITCHING})

    @classmethod
    def parse(cls, output: str) -> ShowCapabilityFeatureMonitorResult:
        """Read ERSPAN capabilities and session limits."""
        lines = Lines(output, r"show capability feature monitor \S+")
        session = lines.expect(r"(ERSPAN \S+ Session):\s*\1 Supported:\s*(\S+)")
        result = ShowCapabilityFeatureMonitorResult(
            session=session[1], supported=_supported(session)
        )
        if (
            maximum := lines.number(r"Maximum No of ERSPAN destination session:\s*(.+)")
        ) is not None:
            result["maximum_sessions"] = maximum
        if (rx := lines.number(r"No of Rx ERSPAN source session:\s*(.+)")) is not None:
            result["rx_sessions"] = rx
        if (tx := lines.number(r"No of Tx ERSPAN source session:\s*(.+)")) is not None:
            result["tx_sessions"] = tx
        if types := lines.value(r"ERSPAN Header Type supported:\s*(.*)"):
            result["header_types"] = types.split(" and ")
        while lines.rows:
            row = lines.expect(r"(.+) Supported:\s*(\S+)")
            add(result.setdefault("features", {}), row[1], _supported(row), row[0])
        return result
