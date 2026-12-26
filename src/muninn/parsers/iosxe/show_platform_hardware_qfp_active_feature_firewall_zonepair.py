"""Parse IOS-XE QFP firewall zonepair output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._inspect import NUMBER, ClassMapName, ZonePairName, counters
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_firewall_zonepair import (  # noqa: E501
        QfpFirewallZonePairResultWithNulls,
    )

BlockAddress = Annotated[str, SchemaDoc("Filler block address within the class.")]


class ClassBlock(TypedDict):
    """Protocol settings and block addresses for a class."""

    id: NotRequired[int]
    number_of_protocols: NotRequired[int]
    protocols: NotRequired[list[int]]
    maxever_packets_per_flow: NotRequired[int]
    action_block_address: NotRequired[str]
    stats_table_address: NotRequired[str]
    stats_block_addresses: NotRequired[list[str]]
    result: NotRequired[list[str]]
    filler_block_in_sw: NotRequired[str]
    filler_block_in_hw: NotRequired[str]


class ZonePair(TypedDict):
    """Endpoints, class group, lookup data, and per-class blocks."""

    id: NotRequired[int]
    source_zone: NotRequired[str]
    source_zone_id: NotRequired[int]
    destination_zone: NotRequired[str]
    destination_zone_id: NotRequired[int]
    class_group: NotRequired[str]
    class_group_id: NotRequired[int]
    lookup_data_in_sw: NotRequired[list[str]]
    lookup_data_in_hw: NotRequired[list[str]]
    classes: NotRequired[dict[ClassMapName, dict[BlockAddress, ClassBlock]]]


class QfpFirewallZonePairResult(TypedDict):
    """Firewall zone pairs by name."""

    zone_pairs: dict[ZonePairName, ZonePair]


_NAME = rf" name:\s*(\S+)\s*\|\s*id:\s*({NUMBER})"
_WORDS = r"\s*(\w+(?:,\s*\w+)*)"


def _class_block(lines: Lines, identifier: str) -> tuple[str, ClassBlock]:
    count = lines.number(r"Number of Protocols:\s*(.+)")
    protocols = lines.value(rf"Protocols:\s*({NUMBER}(?:,\s*{NUMBER})*)")
    maximum = lines.number(r"Maxever number of packet per flow:\s*(.+)")
    addresses = lines.expect(
        r"Filler block/Action block/Stats table addresses:"
        r"\s*(\w+),\s*([^,]+),\s*(\S+)"
    )
    entry = ClassBlock(**counters(id=identifier))
    if has_value(addresses[2]):
        entry["action_block_address"] = addresses[2]
    if has_value(addresses[3]):
        entry["stats_table_address"] = addresses[3]
    if count is not None:
        entry["number_of_protocols"] = count
    if protocols:
        entry["protocols"] = [
            int(p) for p in protocols.split(",") if p.strip().isdecimal()
        ]
    if maximum is not None:
        entry["maxever_packets_per_flow"] = maximum
    if stats := lines.value("Stats blocks addresses:" + _WORDS):
        entry["stats_block_addresses"] = re.split(r",\s*", stats)
    if result := lines.value("Result:" + _WORDS):
        entry["result"] = re.split(r",\s*", result)
    if sw := lines.value(r"Filler block in sw:\s*(\S+)"):
        entry["filler_block_in_sw"] = sw
    if hw := lines.value(r"Filler block in hw:\s*(\S+)"):
        entry["filler_block_in_hw"] = hw
    lines.take("Action block in hw:")
    return addresses[1], entry


def _pair(lines: Lines, identifier: str) -> ZonePair:
    pair = ZonePair(**counters(id=identifier))
    if source := lines.take("Source zone" + _NAME):
        if has_value(source[1]):
            pair["source_zone"] = source[1]
        pair.update(ZonePair(**counters(source_zone_id=source[2])))
    if dest := lines.take("Destination zone" + _NAME):
        if has_value(dest[1]):
            pair["destination_zone"] = dest[1]
        pair.update(ZonePair(**counters(destination_zone_id=dest[2])))
    if group := lines.take("Class group" + _NAME):
        if has_value(group[1]):
            pair["class_group"] = group[1]
        pair.update(ZonePair(**counters(class_group_id=group[2])))
    if sw := lines.value("lookup data in sw:" + _WORDS):
        pair["lookup_data_in_sw"] = re.split(r",\s*", sw)
    if hw := lines.value("lookup data in hw:" + _WORDS):
        pair["lookup_data_in_hw"] = re.split(r",\s*", hw)
    while row := lines.take("Class" + _NAME):
        address, block = _class_block(lines, row[2])
        blocks = pair.setdefault("classes", {}).setdefault(row[1], {})
        add(blocks, address, block, f"{row[0]} at {address}")
    return pair


@register(OS.CISCO_IOSXE, "show platform hardware qfp active feature firewall zonepair")
class ShowQfpFirewallZonePairParser(
    BaseParser[QfpFirewallZonePairResult, "QfpFirewallZonePairResultWithNulls"]
):
    """Parse QFP firewall zonepair output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> QfpFirewallZonePairResult:
        """Read the CLI output."""
        output = re.sub(r"(name:\s*\S+)\s*\n\s*(?=\|)", r"\1 ", output)
        lines = Lines(output, cls.command)
        pairs: dict[str, ZonePair] = {}
        while lines.rows:
            row = lines.expect("Zonepair" + _NAME)
            add(pairs, row[1], _pair(lines, row[2]), row[0])
        return {"zone_pairs": pairs}
