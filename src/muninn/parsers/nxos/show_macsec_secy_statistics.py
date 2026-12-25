"""Parse NX-OS 'show macsec secy statistics' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.parsers.nxos._fields import add_field, field_value, interface_blocks
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_macsec_secy_statistics import (
        ShowMacsecSecyStatisticsResultWithNulls,
    )


AssociationNumber = Annotated[str, SchemaDoc("SAK association number.")]


class InterfaceCounters(TypedDict, total=False):
    """Packet counts common to both interface directions."""

    unicast_uncontrolled_pkts: int
    multicast_uncontrolled_pkts: int
    broadcast_uncontrolled_pkts: int
    uncontrolled_pkts_rx_drop: int
    uncontrolled_pkts_rx_error: int
    unicast_controlled_pkts: int
    multicast_controlled_pkts: int
    broadcast_controlled_pkts: int
    controlled_pkts: int
    controlled_pkts_rx_drop: int
    controlled_pkts_rx_error: int


class InterfaceRx(InterfaceCounters, total=False):
    """Received packets, octets, and rates."""

    in_octets_uncontrolled_bytes: int
    in_octets_controlled_bytes: int
    input_rate_for_uncontrolled_pkts_pps: int
    input_rate_for_uncontrolled_pkts_bps: int
    input_rate_for_controlled_pkts_pps: int
    input_rate_for_controlled_pkts_bps: int


class InterfaceTx(InterfaceCounters, total=False):
    """Transmitted packets, octets, and rates."""

    out_octets_uncontrolled_bytes: int
    out_octets_controlled_bytes: int
    out_octets_common_bytes: int
    output_rate_for_uncontrolled_pkts_pps: int
    output_rate_for_uncontrolled_pkts_bps: int
    output_rate_for_controlled_pkts_pps: int
    output_rate_for_controlled_pkts_bps: int


class SecyTx(TypedDict, total=False):
    """SecY transmit statistics."""

    transform_error_pkts: int
    control_pkts: int
    untagged_pkts: int


class SecyRx(SecyTx, total=False):
    """SecY receive statistics."""

    no_tag_pkts: int
    bad_tag_pkts: int
    no_sci_pkts: int
    unknown_sci_pkts: int
    tagged_control_pkts: int


class SakRx(TypedDict, total=False):
    """Receive counters for a secure association."""

    unchecked_pkts: int
    delayed_pkts: int
    late_pkts: int
    ok_pkts: int
    invalid_pkts: int
    not_valid_pkts: int
    not_using_sa_pkts: int
    unused_sa_pkts: int
    decrypted_in_octets_bytes: int
    validated_in_octets_bytes: int


class SakTx(TypedDict, total=False):
    """Transmit counters for a secure association."""

    encrypted_protected_pkts: int
    too_long_pkts: int
    sa_not_in_use_pkts: int
    encrypted_protected_out_octets_bytes: int


class SecyStatistics(TypedDict, total=False):
    """Interface, SecY and SAK counter sections."""

    interface_rx: InterfaceRx
    interface_tx: InterfaceTx
    secy_rx: SecyRx
    secy_tx: SecyTx
    sak_rx: dict[AssociationNumber, SakRx]
    sak_tx: dict[AssociationNumber, SakTx]


class ShowMacsecSecyStatisticsResult(TypedDict):
    """SecY statistics by port."""

    interfaces: dict[InterfaceName, SecyStatistics]


_SECTIONS = {
    "Interface Rx Statistics:": ("interface_rx", InterfaceRx),
    "Interface Tx Statistics:": ("interface_tx", InterfaceTx),
    "SECY Rx Statistics:": ("secy_rx", SecyRx),
    "SECY Tx Statistics:": ("secy_tx", SecyTx),
}


def _counter(section: dict[str, object], schema: type, line: str) -> None:
    label, value = field_value(line)
    field = re.sub(r"[- ]+", "_", label.lower())
    if re.fullmatch(r"N/A \(.+ not supported\)", value):
        value = "N/A"
    if match := re.fullmatch(r"(\S+) (bytes|pps|bps)", value):
        field += "_" + match[2]
        value = match[1]
    elif placeholder(value) and field + "_pps" in schema.__annotations__:
        # Without a unit there is no rate to assign to either column.
        return
    elif placeholder(value) and "octets" in field:
        field += "_bytes"
    add_field(section, schema, field, value, line)


def _statistics(block: list[str]) -> SecyStatistics:
    data: dict[str, object] = {}
    schema: type | None = None
    section: dict[str, object] = {}
    for line in block:
        if line in _SECTIONS:
            key, schema = _SECTIONS[line]
            section = {}
            insert(data, key, section, line)
        elif match := re.fullmatch(r"SAK (Rx|Tx) Statistics for AN \[(\d+)\]:", line):
            schema = SakRx if match[1] == "Rx" else SakTx
            associations = cast(
                dict[str, object], data.setdefault("sak_" + match[1].lower(), {})
            )
            section = {}
            insert(associations, match[2], section, line)
        elif schema is not None:
            _counter(section, schema, line)
        else:
            raise ValueError(f"Missing statistics heading: {line}")
    if not any(data.values()):
        raise ValueError("Missing SecY statistics")
    return cast(SecyStatistics, data)


@register(
    OS.CISCO_NXOS,
    r"show macsec secy statistics interface "
    rf"(?P<interface>(?!.*[|]){INTERFACE_ARGUMENT})",
    doc_template="show macsec secy statistics interface <interface>",
)
@register(OS.CISCO_NXOS, "show macsec secy statistics")
class ShowMacsecSecyStatisticsParser(
    BaseParser[
        ShowMacsecSecyStatisticsResult, "ShowMacsecSecyStatisticsResultWithNulls"
    ]
):
    """Parse 'show macsec secy statistics'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MACSEC, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacsecSecyStatisticsResult:
        """Read the CLI output."""
        interfaces: dict[str, SecyStatistics] = {}
        echo = rf"show macsec secy statistics(?: interface {INTERFACE_ARGUMENT})?"
        for name, block in interface_blocks(
            lines(output, echo), r"Interface (\S+) MACSEC SecY Statistics:"
        ):
            insert(interfaces, name, _statistics(block), name)
        return {"interfaces": interfaces}
