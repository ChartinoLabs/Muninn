"""Parse IOS-XE group-specific MLD SSM mappings."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import ADDRESS, absent, add_fields, rows
from muninn.registry import register
from muninn.schema import GroupAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_mld_ssm_map_group import (
        ShowIpv6MldSsmMapGroupResultWithNulls,
    )


class Mapping(TypedDict, total=False):
    """SSM mode, database, and source addresses."""

    group_mode_ssm: str
    database: str
    sources: list[str]


class ShowIpv6MldSsmMapGroupResult(TypedDict):
    """SSM mappings by group address."""

    groups: dict[GroupAddress, Mapping]


_DETAILS = (
    re.compile(r"Group mode ssm *: *(?P<group_mode_ssm>.+)"),
    re.compile(r"Database *: *(?P<database>.+)"),
)


def _source(mapping: Mapping, address: str, line: str) -> None:
    if not re.fullmatch(ADDRESS, address) or address in mapping.get("sources", []):
        raise ValueError(f"Invalid or duplicate SSM source: {line}")
    mapping.setdefault("sources", []).append(address)


@register(
    OS.CISCO_IOSXE,
    rf"show ipv6 mld vrf (?P<vrf>[^\s|]+) ssm-map (?P<group>{ADDRESS})",
    doc_template="show ipv6 mld vrf <vrf> ssm-map <group>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show ipv6 mld ssm-map (?P<group>{ADDRESS})",
    doc_template="show ipv6 mld ssm-map <group>",
)
class ShowIpv6MldSsmMapGroupParser(
    BaseParser[ShowIpv6MldSsmMapGroupResult, "ShowIpv6MldSsmMapGroupResultWithNulls"]
):
    """Parse show ipv6 mld ssm-map for a group."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6MldSsmMapGroupResult:
        """Attach wrapped source addresses to the printed group."""
        groups: dict[str, Mapping] = {}
        mapping = None
        in_sources = False
        for line in rows(output):
            if match := re.fullmatch(rf"Group address *: *({ADDRESS})", line):
                if match[1] in groups:
                    raise ValueError(f"Duplicate SSM group: {line}")
                mapping = groups[match[1]] = Mapping()
                in_sources = False
            elif mapping is None:
                raise ValueError(f"Expected SSM group: {line}")
            elif in_sources:
                _source(mapping, line, line)
            elif match := re.fullmatch(r"Source list *: *(.*)", line):
                in_sources = True
                if not absent(match[1]):
                    _source(mapping, match[1], line)
            else:
                add_fields(cast(dict[str, object], mapping), line, _DETAILS)
        return {"groups": groups}
