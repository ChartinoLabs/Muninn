"""Parse IOS-XE show ip igmp ssm-mapping <group>."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks
from muninn.parsers.iosxe._multicast import content_lines, unset
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import GroupAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_igmp_ssm_mapping_group import (
        ShowIpIgmpSsmMappingGroupResultWithNulls,
    )


class Mapping(TypedDict, total=False):
    """SSM database and source addresses for a group."""

    database: str
    source_list: list[str]


class ShowIpIgmpSsmMappingGroupResult(TypedDict):
    """SSM mappings by group."""

    groups: dict[GroupAddress, Mapping]


def _mapping(rows: list[str]) -> Mapping:
    entry = Mapping()
    seen: set[str] = set()
    sources: list[str] = []
    reading_sources = False
    for line in rows:
        if match := re.fullmatch(r"(Database|Source list)\s*:\s*(.*)", line):
            label, value = match.groups()
            if label in seen:
                raise ValueError(f"Duplicate SSM field: {line}")
            seen.add(label)
            reading_sources = label == "Source list"
            if unset(value):
                continue
            if not reading_sources:
                entry["database"] = value
                continue
        else:
            value = line
        if not reading_sources or not re.fullmatch(IPV4_ADDRESS, value):
            raise ValueError(f"Invalid SSM mapping: {line}")
        if value in sources:
            raise ValueError(f"Duplicate SSM source: {line}")
        sources.append(value)
    if sources:
        entry["source_list"] = sources
    return entry


@register(
    OS.CISCO_IOSXE,
    rf"show ip igmp vrf (?P<vrf>[^\s|]+) ssm-mapping (?P<group>{IPV4_ADDRESS})",
    doc_template="show ip igmp vrf <vrf> ssm-mapping <group>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show ip igmp ssm-mapping (?P<group>{IPV4_ADDRESS})",
    doc_template="show ip igmp ssm-mapping <group>",
)
class ShowIpIgmpSsmMappingGroupParser(
    BaseParser[
        ShowIpIgmpSsmMappingGroupResult, "ShowIpIgmpSsmMappingGroupResultWithNulls"
    ]
):
    """Parse show ip igmp ssm-mapping <group>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpSsmMappingGroupResult:
        """Collect continuation addresses under their group."""
        groups: dict[str, Mapping] = {}
        for header, rows in blocks(
            content_lines(output), rf"Group address:\s*({IPV4_ADDRESS})"
        ):
            add(groups, header[1], _mapping(rows), header[0])
        if not groups:
            raise ValueError("No SSM group mappings")
        return {"groups": groups}
