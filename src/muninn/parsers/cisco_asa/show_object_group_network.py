"""Parse Cisco ASA ``show object-group network``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._columns import is_unset
from muninn.parsers.iosxe._fields import add, named_blocks
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_object_group_network import (
        ShowObjectGroupNetworkResultWithNulls,
    )


class NetworkGroup(TypedDict, total=False):
    """Network group description, addresses, and object references."""

    description: str
    networks: dict[Annotated[str, SchemaDoc("Network address.")], list[str]]
    hosts: list[str]
    objects: list[str]
    groups: list[str]


class ShowObjectGroupNetworkResult(TypedDict):
    """Network object groups keyed by configured name."""

    object_groups: dict[
        Annotated[str, SchemaDoc("Network object group name.")], NetworkGroup
    ]


_REFERENCES = {
    "network-object host": "hosts",
    "network-object object": "objects",
    "group-object": "groups",
}


def _group(rows: list[str]) -> NetworkGroup:
    fields: dict = {}
    for line in rows:
        if m := re.fullmatch(r"description:?\s+(.+)", line):
            if not is_unset(m[1]):
                add(fields, "description", m[1], line)
            continue
        if m := re.fullmatch(
            rf"network-object ({IPV4_ADDRESS}) ({IPV4_ADDRESS})", line
        ):
            values = fields.setdefault("networks", {}).setdefault(m[1], [])
        elif (m := re.fullmatch(r"(.+) (\S+)", line)) and m[1] in _REFERENCES:
            values = fields.setdefault(_REFERENCES[m[1]], [])
        else:
            raise ValueError(f"Invalid network object: {line}")
        if m[2] in values:
            raise ValueError(f"Repeated object: {line}")
        values.append(m[2])
    if not fields:
        raise ValueError("Missing network objects")
    return cast(NetworkGroup, fields)


@register(OS.CISCO_ASA, "show object-group network")
class ShowObjectGroupNetworkParser(
    BaseParser[ShowObjectGroupNetworkResult, "ShowObjectGroupNetworkResultWithNulls"]
):
    """Parser for Cisco ASA ``show object-group network``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowObjectGroupNetworkResult:
        """Parse ``show object-group network`` CLI output."""
        groups = named_blocks(
            cli_lines(output), re.compile(r"object-group network (\S+)")
        )
        return {"object_groups": {name: _group(rows) for name, rows in groups.items()}}
