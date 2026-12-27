"""Parse IOS-XE FED Insight NPL client table entries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fed_insight_l2l3 import SWITCH, SWITCH_DOC, insight_lines
from muninn.parsers.iosxe._fed_punt import HEX
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_fed_fwd_asic_insight_npl_table import (  # noqa: E501
        ShowFedInsightNplTableResultWithNulls,
    )

Location = Annotated[str, SchemaDoc("Table entry location.")]


class Fields(TypedDict):
    """Client key or mask and the printed method reference."""

    get_field_by_name: NotRequired[str]
    port_id: NotRequired[str]
    smac: NotRequired[str]
    vid: NotRequired[str]


class Payload(TypedDict):
    """DOT1X client result payload."""

    client_policy_id: NotRequired[str]
    client_vlan: NotRequired[str]
    drop: NotRequired[str]
    ipv4_policy_valid: NotRequired[str]
    ipv6_policy_valid: NotRequired[str]
    vlan_overwrite: NotRequired[str]


class Client(TypedDict):
    """NPL entry and client action at a given location."""

    number: NotRequired[int]
    key: Fields
    mask: NotRequired[Fields]
    action: NotRequired[str]
    dot1x_client_result: NotRequired[Payload]


class ShowFedInsightNplTableResult(TypedDict):
    """NPL client table entries."""

    locations: dict[Location, Client]


def _fields(lines: Lines) -> Fields:
    fields = Fields()
    if method := lines.take(
        r"get_field_by_name:\s*=(<bound method .+ of <.+; proxy of <Swig Object "
        rf"of type '.+ >::key_type \*' at {HEX}> >>)"
    ):
        fields["get_field_by_name"] = method[1]
    if lines.take("port:"):
        port = lines.expect(rf"id:\s*=({HEX}|{PLACEHOLDER})")
        if not is_placeholder(port[1]):
            fields["port_id"] = port[1]
    if smac := lines.value(rf"smac:\s*=({HEX}|{PLACEHOLDER})"):
        fields["smac"] = smac
    if vid := lines.value(rf"vid:\s*=({HEX}|{PLACEHOLDER})"):
        fields["vid"] = vid
    if not fields:
        raise ValueError(f"Missing client key or mask fields before {lines.next_line}")
    return fields


def _payload(lines: Lines) -> Payload:
    fields: dict[str, str] = {}
    while lines.rows and not lines.next_line.startswith("- #"):
        row = lines.expect(rf"(\w+):\s*=({HEX}|{PLACEHOLDER})")
        if row[1] not in Payload.__annotations__:
            raise ValueError(f"Invalid payload field: {row[0]}")
        add(fields, row[1], row[2], row[0])
    if not fields:
        raise ValueError("Missing client payload")
    return cast(Payload, {k: v for k, v in fields.items() if not is_placeholder(v)})


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"npl_table\((?P<table_name>[^()|\s]+)\)",
    doc_template=SWITCH_DOC + "npl_table(<table-name>)",
)
class ShowFedInsightNplTableParser(
    BaseParser[ShowFedInsightNplTableResult, "ShowFedInsightNplTableResultWithNulls"]
):
    """Parse FED Insight NPL client table entries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowFedInsightNplTableResult:
        """Read NPL client table entries."""
        # SDK method references can wrap at any of these word boundaries.
        output = re.sub(r"\r?\n[ \t]*(?=of <|of type '|>::key_type )", " ", output)
        lines = insight_lines(output)
        locations: dict[str, Client] = {}
        while lines.rows:
            index = lines.expect(rf"- # {NUMBER}")
            lines.expect("key:")
            client = Client(key=_fields(lines))
            if index[1]:
                client["number"] = int(index[1])
            loc = lines.expect(rf"loc:\s*=({HEX})")
            if lines.take("mask:"):
                client["mask"] = _fields(lines)
            lines.expect("value:")
            if action := lines.value(rf"action:\s*({PLACEHOLDER}|\S+)"):
                client["action"] = action
            if lines.take("payloads:"):
                lines.expect("dot1x_client_result:")
                client["dot1x_client_result"] = _payload(lines)
            add(locations, loc[1], client, loc[0])
        if not locations:
            raise ValueError("Missing NPL client entries")
        return {"locations": locations}
