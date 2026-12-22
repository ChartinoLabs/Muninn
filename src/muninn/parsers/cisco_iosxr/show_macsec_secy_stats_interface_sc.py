"""IOS-XR SecY counters for one MACsec interface and its secure channels."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_macsec_secy_stats_interface_sc import (
        SecyStatsResultWithNulls,
    )

TxAssociationNumber = Annotated[str, SchemaDoc("Transmit security association number.")]
RxAssociationNumber = Annotated[str, SchemaDoc("Receive security association number.")]
RxChannelNumber = Annotated[str, SchemaDoc("Receive secure channel number.")]


class InterfaceStats(TypedDict, total=False):
    """Interface counters, independent of SC and SA statistics."""

    in_pkts_untagged: int
    in_pkts_no_tag: int
    in_pkts_bad_tag: int
    in_pkts_unknown_sci: int
    in_pkts_no_sci: int
    in_pkts_overrun: int
    in_octets_validated: int
    in_octets_decrypted: int
    out_pkts_untagged: int
    out_pkts_too_long: int
    out_octets_protected: int
    out_octets_encrypted: int


class TxAssociation(TypedDict, total=False):
    """Transmit counters for one association number."""

    out_pkts_protected: int
    out_pkts_encrypted: int
    next_pn: int


class TxChannel(TypedDict, total=False):
    """The transmit channel and its association slots."""

    out_pkts_protected: int
    out_pkts_encrypted: int
    out_octets_protected: int
    out_octets_encrypted: int
    out_pkts_too_long: int
    tx_sa: dict[TxAssociationNumber, TxAssociation]


class RxAssociation(TypedDict, total=False):
    """Receive counters for one association on one channel."""

    in_pkts_unused_sa: int
    in_pkts_not_using_sa: int
    in_pkts_not_valid: int
    in_pkts_invalid: int
    in_pkts_ok: int
    next_pn: int


class RxErrors(TypedDict, total=False):
    """Receive validation and replay counters."""

    in_pkts_unchecked: int
    in_pkts_delayed: int
    in_pkts_late: int
    in_pkts_invalid: int
    in_pkts_not_valid: int
    in_pkts_not_using_sa: int
    in_pkts_unused_sa: int
    in_pkts_no_sa: int


class RxChannel(RxErrors, total=False):
    """Receive channel with its own association slots."""

    in_pkts_ok: int
    in_pkts_untagged_hit: int
    in_octets_validated: int
    in_octets_decrypted: int
    rx_sa: dict[RxAssociationNumber, RxAssociation]


class SecyStatsResult(TypedDict, total=False):
    """Per-slot data and receive totals independent of hardware slot assignments."""

    interface_stats: InterfaceStats
    tx_sc: TxChannel
    rx_sc: dict[RxChannelNumber, RxChannel]
    rx_sc_totals: RxErrors


_SLOT = re.compile(r"(RxSC|TxSA|RxSA)\s+(\d+)\s*:.*", re.I)
_COUNTER = re.compile(r"([a-zA-Z]+)\s*:\s*(\d+)")
_SCHEMAS = {
    "interface_stats": InterfaceStats,
    "tx_sc": TxChannel,
    "rx_sc": RxChannel,
    "rx_sa": RxAssociation,
    "tx_sa": TxAssociation,
}
_FIELDS = {
    scope: {
        field.replace("_", ""): field
        for field, tp in schema.__annotations__.items()
        if tp is int
    }
    for scope, schema in _SCHEMAS.items()
}
_HEADERS = {
    "interface stats": "interface_stats",
    "txsc stats": "tx_sc",
    "sc stats": "",
    "rxsc stats": "",
    "txsa stats": "",
    "rxsa stats": "",
}


def _blocks(output: str) -> dict[tuple[str, ...], dict[str, int]]:
    """Index counters by scope, receive slot (if any), and association number."""
    blocks: dict[tuple[str, ...], dict[str, int]] = {}
    path: tuple[str, ...] = ()
    rx_slot = ""
    for line in output.splitlines():
        line = line.strip()
        heading = line.lower().replace(" statistics", " stats")
        if heading in _HEADERS:
            scope = _HEADERS[heading]
            path = (scope,) if scope else ()
        elif slot := _SLOT.fullmatch(line):
            kind, number = slot[1].lower(), slot[2]
            if kind == "rxsc":
                rx_slot = number
                path = ("rx_sc", number)
            elif kind == "txsa":
                path = ("tx_sa", number)
            elif rx_slot:
                path = ("rx_sa", rx_slot, number)
            else:
                raise ValueError("RxSA without a receive channel")
        elif path and (match := _COUNTER.fullmatch(line)):
            if field := _FIELDS[path[0]].get(match[1].lower()):
                values = blocks.setdefault(path, {})
                if field in values:
                    raise ValueError(f"Repeated {field} in {path}")
                values[field] = int(match[2])
    return blocks


@register(
    OS.CISCO_IOSXR,
    r"show macsec secy stats interface (?P<interface>\S+(?: \S+)?) sc",
    doc_template="show macsec secy stats interface <interface> sc",
)
class ShowMacsecSecyStatsInterfaceScParser(
    BaseParser[SecyStatsResult, "SecyStatsResultWithNulls"]
):
    """Parse SecY interface, secure channel and association statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MACSEC, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> SecyStatsResult:
        """Sum only SC errors, never the same events repeated under each SA."""
        result: SecyStatsResult = {}
        totals: dict[str, int] = {}
        for path, values in _blocks(output).items():
            if path[0] == "interface_stats":
                result["interface_stats"] = cast(InterfaceStats, values)
            elif path[0] == "tx_sc":
                result["tx_sc"] = cast(TxChannel, values)
            elif path[0] == "tx_sa":
                tx = result.setdefault("tx_sc", {})
                tx.setdefault("tx_sa", {})[path[1]] = cast(TxAssociation, values)
            elif path[0] == "rx_sc":
                result.setdefault("rx_sc", {})[path[1]] = cast(RxChannel, values)
                for field, value in values.items():
                    if field in RxErrors.__annotations__:
                        totals[field] = totals.get(field, 0) + value
            else:
                rx = result.setdefault("rx_sc", {}).setdefault(path[1], {})
                rx.setdefault("rx_sa", {})[path[2]] = cast(RxAssociation, values)
        if totals:
            result["rx_sc_totals"] = cast(RxErrors, totals)
        if not result:
            raise ValueError("No MACsec SecY counters")
        return result
