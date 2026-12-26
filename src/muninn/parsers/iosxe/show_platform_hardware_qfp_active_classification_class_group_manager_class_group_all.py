"""Parse IOS-XE QFP classification class groups."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines, is_placeholder

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_classification_class_group_manager_class_group_all import (  # noqa: E501
        ShowQfpClassGroupsResultWithNulls,
    )


Client = Annotated[str, SchemaDoc("Classification client name.")]
GroupId = Annotated[str, SchemaDoc("Class group ID within the client.")]


class ClassGroup(TypedDict):
    """Class group with an optional descriptive name."""

    name: NotRequired[str]


class ShowQfpClassGroupsResult(TypedDict):
    """Class groups by client and ID."""

    class_groups: dict[Client, dict[GroupId, ClassGroup]]


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active "
    "classification class-group-manager class-group all",
)
@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active "
    "classification class-group-manager class-group client cce all",
)
class ShowQfpClassGroupsParser(
    BaseParser[ShowQfpClassGroupsResult, "ShowQfpClassGroupsResultWithNulls"]
):
    """Parse QFP classification class groups."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpClassGroupsResult:
        """Read classification class groups from the CLI output."""
        lines = cli_lines(output)
        if not lines or not re.fullmatch(
            r"QFP classification class (?:client )?all group", lines[0]
        ):
            raise ValueError(f"Expected class group heading: {lines[:1]}")

        groups: dict[str, dict[str, ClassGroup]] = {}
        for line in lines[1:]:
            match = re.fullmatch(r"class-group\s+\[([^:\s]+):(\d+)\](?:\s+(.+))?", line)
            if not match:
                raise ValueError(f"Invalid class group: {line}")
            client, group_id, name = match.groups()
            group: ClassGroup = {}
            if name and not is_placeholder(name):
                group["name"] = name
            add(groups.setdefault(client, {}), group_id, group, line)
        if not groups:
            raise ValueError("Missing class groups")
        return {"class_groups": groups}
