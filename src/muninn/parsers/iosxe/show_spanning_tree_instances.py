"""Parse IOS-XE 'show spanning-tree instances' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_spanning_tree_instances import (
        ShowSpanningTreeInstancesResultWithNulls,
    )


class ShowSpanningTreeInstancesResult(TypedDict):
    """Parsed spanning-tree instances data."""

    max_instances: int


@register(OS.CISCO_IOSXE, "show spanning-tree instances")
class ShowSpanningTreeInstancesParser(
    BaseParser[
        ShowSpanningTreeInstancesResult, "ShowSpanningTreeInstancesResultWithNulls"
    ]
):
    """Parse 'show spanning-tree instances'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.STP})

    @classmethod
    def parse(cls, output: str) -> ShowSpanningTreeInstancesResult:
        """Extract spanning-tree instances data."""
        for line in output.splitlines():
            if match := re.fullmatch(
                r"MAX STP instances supported is (\d+)", line.strip()
            ):
                return {"max_instances": int(match[1])}
        msg = "Missing maximum STP instance count"
        raise ValueError(msg)
