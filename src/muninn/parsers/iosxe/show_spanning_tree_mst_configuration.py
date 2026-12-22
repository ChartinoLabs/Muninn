"""Parse IOS-XE 'show spanning-tree mst configuration' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_placeholder
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_spanning_tree_mst_configuration import (
        ShowSpanningTreeMstConfigurationResultWithNulls,
    )

MstInstanceNumber = Annotated[str, SchemaDoc("MST instance number.")]


class MstMapping(TypedDict):
    """VLAN ranges assigned to one instance."""

    mapped_vlans: NotRequired[list[str]]


_MAPPING = re.compile(r"\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*")


def _mapping(vlans: str) -> MstMapping:
    if is_placeholder(vlans):
        return MstMapping()
    if not _MAPPING.fullmatch(vlans):
        msg = f"Invalid MST VLAN mapping: {vlans}"
        raise ValueError(msg)
    return MstMapping(mapped_vlans=vlans.split(","))


class ShowSpanningTreeMstConfigurationResult(TypedDict):
    """Parsed spanning-tree mst configuration data."""

    name: NotRequired[str]
    revision: int
    instances_configured: int
    instances: dict[MstInstanceNumber, MstMapping]


@register(OS.CISCO_IOSXE, "show spanning-tree mst configuration")
class ShowSpanningTreeMstConfigurationParser(
    BaseParser[
        ShowSpanningTreeMstConfigurationResult,
        "ShowSpanningTreeMstConfigurationResultWithNulls",
    ]
):
    """Parse 'show spanning-tree mst configuration'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.STP})

    @classmethod
    def parse(cls, output: str) -> ShowSpanningTreeMstConfigurationResult:
        """Extract spanning-tree mst configuration data."""
        name = None
        revision = count = None
        instances: dict[str, MstMapping] = {}
        for line in output.splitlines():
            line = line.strip()
            if match := re.fullmatch(r"Name\s+\[(.*)\]", line):
                name = match[1].strip()
            elif match := re.fullmatch(
                r"Revision\s+(\d+)\s+Instances configured (\d+)", line
            ):
                revision, count = int(match[1]), int(match[2])
            elif line and line.split()[0].isdecimal():
                instance, vlans = line.split()
                if instance in instances:
                    msg = f"Duplicate MST instance: {line}"
                    raise ValueError(msg)
                instances[instance] = _mapping(vlans)
        if name is None or revision is None or count != len(instances):
            msg = "Incomplete MST configuration"
            raise ValueError(msg)
        result: ShowSpanningTreeMstConfigurationResult = {
            "revision": revision,
            "instances_configured": count,
            "instances": instances,
        }
        if not is_placeholder(name):
            result["name"] = name
        return result
