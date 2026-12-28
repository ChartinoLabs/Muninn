"""Parse IOS-XE show hw-module subslot attribute output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._security import NUMBER, PLACEHOLDER, Lines, has_value
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_hw_module_subslot_attribute import (
        ShowHwModuleSubslotAttributeResultWithNulls,
    )


class BasicAttributes(TypedDict, total=False):
    """Module dimensions, power, and control features."""

    length: int
    version: str
    module_type: str
    width: str
    power_rating: int
    control_endpoint_count: int
    daughter_board_count: int
    kr_support: str
    gpio_16_bit: str
    submodule_reset_support: str


class ExtendedAttributes(TypedDict, total=False):
    """Port attributes and object identifiers for a module."""

    module: str
    port_type: str
    range_start: int
    range_end: int
    max_iid: int
    connector: str
    network_clocking: str
    module_oid: str
    port_oid: str


class ShowHwModuleSubslotAttributeResult(TypedDict):
    """Subslot module identification and attributes."""

    slot: str
    bay: str
    board: str
    module: str
    spa_type: str
    daughter_board: str
    base_mac_address: NotRequired[str]
    mac_block_size: NotRequired[int]
    endpoint_mac_address_offsets: NotRequired[list[int]]
    basic_attributes: NotRequired[BasicAttributes]
    extended_attributes: NotRequired[ExtendedAttributes]


def _basic(lines: Lines) -> BasicAttributes:
    values: dict[str, object] = {}
    first = lines.expect(
        rf"Basic attributes : length {NUMBER}, version \[(.+?)\], "
        r"module-type \[(.+?)\], width \[(.+?)\]"
    )
    if first[1]:
        values["length"] = int(first[1])
    values.update(version=first[2], module_type=first[3], width=first[4])
    if power := lines.take(
        rf"Power Rating \[{NUMBER}\], Control Endpoint count \[{NUMBER}\], "
        rf"Daughter Board Count \[{NUMBER}\]"
    ):
        for i, key in enumerate(
            ("power_rating", "control_endpoint_count", "daughter_board_count"), 1
        ):
            if power[i]:
                values[key] = int(power[i])
    if features := lines.take(
        r"KR Support \[(.+?)\], 16-bit GPIO \[(.+?)\], "
        r"Submodule reset support \[(.+?)\]"
    ):
        values.update(
            kr_support=features[1],
            gpio_16_bit=features[2],
            submodule_reset_support=features[3],
        )
    return cast(BasicAttributes, {k: v for k, v in values.items() if has_value(str(v))})


def _extended(lines: Lines, module: str) -> ExtendedAttributes:
    values: dict[str, object] = {"module": module}
    if port := lines.take(
        rf"Port type (.+?) Range \[{NUMBER} {NUMBER}\] Per-port Information : "
        rf"Max IID \[{NUMBER}\] Connector \[(.+?)\] Network clocking \[(.+?)\]"
    ):
        values.update(port_type=port[1], connector=port[5], network_clocking=port[6])
        for i, key in enumerate(("range_start", "range_end", "max_iid"), 2):
            if port[i]:
                values[key] = int(port[i])
    for label in ("Module", "Port"):
        if oid := lines.value(rf"{label} OID: (\d+(?: \d+)*|{PLACEHOLDER})"):
            values[label.lower() + "_oid"] = oid
    return cast(
        ExtendedAttributes, {k: v for k, v in values.items() if has_value(str(v))}
    )


@register(
    OS.CISCO_IOSXE,
    r"show hw-module subslot (?P<subslot>\d+(?:/\d+)?) attribute",
    doc_template="show hw-module subslot <subslot> attribute",
)
class ShowHwModuleSubslotAttributeParser(
    BaseParser[
        ShowHwModuleSubslotAttributeResult,
        "ShowHwModuleSubslotAttributeResultWithNulls",
    ]
):
    """Parse show hw-module subslot attribute on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowHwModuleSubslotAttributeResult:
        """Read basic and extended module attributes."""
        lines = Lines("\n".join(cli_lines(output)))
        header = lines.expect(
            r"Slot (\d+) Bay (\d+) Board (\d+) "
            r"Module\[(.+?)\] spa_type (\S+) Daughter Board (.+)"
        )
        result = ShowHwModuleSubslotAttributeResult(
            slot=header[1],
            bay=header[2],
            board=header[3],
            module=header[4],
            spa_type=header[5],
            daughter_board=header[6],
        )
        if mac := lines.take(
            rf"Base mac_addr ({MAC_ADDRESS}|{PLACEHOLDER}) mac_blk_sz {NUMBER}\s+"
            rf"Endpt MAC Address offset\(s\) : (\d+(?: \d+)*|{PLACEHOLDER})"
        ):
            if has_value(mac[1]):
                result["base_mac_address"] = mac[1]
            if mac[2]:
                result["mac_block_size"] = int(mac[2])
            if has_value(mac[3]):
                result["endpoint_mac_address_offsets"] = [
                    int(n) for n in mac[3].split()
                ]
        if lines.next_line.startswith("Basic attributes"):
            result["basic_attributes"] = _basic(lines)
        if extended := lines.take(r"Extended Attributes for \[(.+?)\]"):
            result["extended_attributes"] = _extended(lines, extended[1])
        lines.finish()
        return result
