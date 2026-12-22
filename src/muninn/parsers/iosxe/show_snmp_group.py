"""Parse IOS-XE show snmp group."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_snmp_group import SnmpGroupEntry, parse_snmp_group_block
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_snmp_group import ShowSnmpGroupResultWithNulls

GroupName = Annotated[str, SchemaDoc("SNMP group name.")]
SecurityModel = Annotated[
    str, SchemaDoc("SNMP security model including the security level when shown.")
]
ContextName = Annotated[
    str,
    SchemaDoc("SNMP context name or `<no context specified>` when none is specified."),
]


class ShowSnmpGroupResult(TypedDict):
    """Fields reported by show snmp group."""

    groups: NotRequired[
        dict[GroupName, dict[SecurityModel, dict[ContextName, SnmpGroupEntry]]]
    ]
    community_groups: NotRequired[dict[SecurityModel, int]]


@register(OS.CISCO_IOSXE, r"show snmp group")
class ShowSnmpGroupParser(
    BaseParser[ShowSnmpGroupResult, "ShowSnmpGroupResultWithNulls"]
):
    """Parse show snmp group."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SNMP})

    @classmethod
    def parse(cls, output: str) -> ShowSnmpGroupResult:
        """Extract structured data from the CLI reply."""
        groups: dict[str, dict[str, dict[str, SnmpGroupEntry]]] = {}
        counts: dict[str, int] = {}
        for block in re.split(r"\n\s*\n", output):
            entry = parse_snmp_group_block(block.splitlines())
            if entry:
                model = entry["security_model"]
                if model.startswith("v3"):
                    context = entry.get("context_name", "<no context specified>")
                    groups.setdefault(entry["group_name"], {}).setdefault(model, {})[
                        context
                    ] = entry
                else:
                    # v1/v2c group names are masked community strings.
                    counts[model] = counts.get(model, 0) + 1
        if not groups and not counts:
            msg = "No SNMP groups found"
            raise ValueError(msg)
        result: ShowSnmpGroupResult = {}
        if groups:
            result["groups"] = groups
        if counts:
            result["community_groups"] = counts
        return result
