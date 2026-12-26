"""Parse IOS-XE subscriber attribute maps."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

from ._fields import add
from ._security import Lines

if TYPE_CHECKING:
    from ...nulls.iosxe.show_parameter_map_type_subscriber_attribute_to_service import (
        ShowParameterMapTypeSubscriberAttributeToServiceResultWithNulls,
    )

ParameterMapName = Annotated[str, SchemaDoc("Subscriber parameter map name.")]


class MapAction(TypedDict):
    """An action and its argument."""

    type: str
    value: str


class AttributeMap(TypedDict):
    """Match on a subscriber attribute and execute numbered actions."""

    attribute: str
    operator: str
    value: str
    actions: NotRequired[dict[SequenceNumber, MapAction]]


class ShowParameterMapTypeSubscriberAttributeToServiceResult(TypedDict):
    """Subscriber attribute maps keyed by name and map sequence."""

    parameter_maps: dict[ParameterMapName, dict[SequenceNumber, AttributeMap]]


def _attribute_map(row: re.Match[str], lines: Lines) -> AttributeMap:
    entry = AttributeMap(attribute=row[2], operator=row[3], value=row[4])
    if not lines.take(r"Action\(s\):"):
        return entry
    actions: dict[str, MapAction] = {}
    while action := lines.take(r"(\d+)\s+(\S+)\s+(.+)"):
        add(actions, action[1], MapAction(type=action[2], value=action[3]), action[0])
    if not actions:
        raise ValueError(f"Missing action for {row[0]}: {lines.next_line}")
    entry["actions"] = actions
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show parameter-map type subscriber attribute-to-service name (?P<name>[^\s|]+)",
    doc_template="show parameter-map type subscriber attribute-to-service name <name>",
)
class ShowParameterMapTypeSubscriberAttributeToServiceParser(
    BaseParser[
        ShowParameterMapTypeSubscriberAttributeToServiceResult,
        "ShowParameterMapTypeSubscriberAttributeToServiceResultWithNulls",
    ]
):
    """Parse subscriber attribute maps."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowParameterMapTypeSubscriberAttributeToServiceResult:
        """Read the reported entries."""
        lines = Lines(
            output, r"show parameter-map type subscriber attribute-to-service name \S+"
        )
        name = lines.expect(r"Parameter-map name:\s+(\S+)")[1]
        maps: dict[str, AttributeMap] = {}
        while lines.rows:
            row = lines.expect(r'Map:\s+(\d+)\s+(\S+)\s+(\S+)\s+"(.+)"')
            add(maps, row[1], _attribute_map(row, lines), row[0])
        if not maps:
            raise ValueError("No subscriber attribute mappings")
        return ShowParameterMapTypeSubscriberAttributeToServiceResult(
            parameter_maps={name: maps}
        )
