"""Parse NX-OS 'show macsec mka statistics' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._cli import insert
from ._fields import add_field, interface_name
from ._tables import blocks, check_new, lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_macsec_mka_statistics import (
        ShowMacsecMkaStatisticsResultWithNulls,
    )


Ckn = Annotated[str, SchemaDoc("Connectivity association key name.")]


class SessionEvents(TypedDict, total=False):
    """MKA session events."""

    secured_events: int
    deleted_secured_events: int
    keepalive_timeout_events: int


class CaStatistics(TypedDict, total=False):
    """Connectivity association statistics."""

    pairwise_cak_rekeys: int


class SaStatistics(TypedDict, total=False):
    """Secure association key statistics."""

    saks_generated: int
    saks_rekeyed: int
    saks_received: int
    sak_responses_received: int


class MkpduStatistics(TypedDict, total=False):
    """MKPDUs and their distributed SAK subsets by direction."""

    mkpdus_validated_rx: int
    mkpdus_validated_rx_distributed_sak: int
    mkpdus_transmitted: int
    mkpdus_transmitted_distributed_sak: int


class IdbStatistics(TypedDict, total=False):
    """Interface database statistics."""

    mkpdus_tx_success: int
    mkpdus_tx_fail: int
    mkpdus_tx_pkt_build_fail: int
    mkpdus_no_tx_on_intf_down: int
    mkpdus_no_rx_on_intf_down: int
    mkpdus_rx_ca_not_found: int
    mkpdus_rx_error: int
    mkpdus_rx_success: int


class SessionFailures(TypedDict, total=False):
    """Session failures."""

    bring_up_failures: int


class SakFailures(TypedDict, total=False):
    """Key generation and wrapping failures."""

    sak_generation: int
    hash_key_generation: int
    sak_encryption_wrap: int
    sak_decryption_unwrap: int
    sak_cipher_mismatch: int


class CaFailures(TypedDict, total=False):
    """Connectivity association failures."""

    ick_derivation: int
    kek_derivation: int
    invalid_peer_macsec_capability: int


class MacsecFailures(TypedDict, total=False):
    """Secure association installation failures."""

    rx_sa_installation: int
    tx_sa_installation: int


class MkpduFailures(TypedDict, total=False):
    """MKPDU failures and drops by reason."""

    mkpdu_tx: int
    mkpdu_rx_validation: int
    mkpdu_rx_bad_peer_mn: int
    mkpdu_rx_non_recent_peerlist_mn: int
    mkpdu_rx_drop_sakuse_kn_mismatch: int
    mkpdu_rx_drop_sakuse_rx_not_set: int
    mkpdu_rx_drop_sakuse_key_mi_mismatch: int
    mkpdu_rx_drop_sakuse_an_not_in_use: int
    mkpdu_rx_drop_sakuse_ks_rx_tx_not_set: int
    mkpdu_rx_drop_packet_ethertype_mismatch: int
    mkpdu_rx_drop_packet_destmac_mismatch: int


class GlobalStatistics(TypedDict, total=False):
    """Global MKPDU errors."""

    mkpdus_rx_invalid_ckn: int
    mkpdus_tx_pkt_build_fail: int


class Statistics(TypedDict, total=False):
    """Counter sections reported for a scope."""

    session_events: SessionEvents
    ca_statistics: CaStatistics
    sa_statistics: SaStatistics
    mkpdu_statistics: MkpduStatistics
    idb_statistics: IdbStatistics
    session_failures: SessionFailures
    sak_failures: SakFailures
    ca_failures: CaFailures
    macsec_failures: MacsecFailures
    mkpdu_failures: MkpduFailures
    global_statistics: GlobalStatistics


class Interface(TypedDict, total=False):
    """MKA statistics for the session and individual associations."""

    per_ca: dict[Ckn, Statistics]
    session: Statistics


class ShowMacsecMkaStatisticsResult(TypedDict, total=False):
    """Global or interface MKA counters."""

    global_statistics: Statistics
    error_counter_totals: Statistics
    interfaces: dict[InterfaceName, Interface]


_SCOPE = (
    r"MKA Global Statistics|MKA Error Counter Totals|"
    r"(?:(?P<per_ca>Per-CA) )?MKA Statistics for Session on interface \((?P<port>\S+)\)"
    r"(?(per_ca) with CKN (?P<ckn>\S+))"
)
_SECTIONS = {
    "MKA Session Events:": "session_events",
    "CA Statistics": "ca_statistics",
    "SA Statistics": "sa_statistics",
    "MKPDU Statistics": "mkpdu_statistics",
    "MKA IDB Statistics": "idb_statistics",
    "Session Failures": "session_failures",
    "SAK Failures": "sak_failures",
    "CA Failures": "ca_failures",
    "MACsec Failures": "macsec_failures",
    "MKPDU Failures": "mkpdu_failures",
    "Global Statistics": "global_statistics",
}


def _counters(schema: type, rows: list[str]) -> dict[str, object]:
    counters: dict[str, object] = {}
    previous = ""
    for line in rows:
        if not (row := re.fullmatch(r"([^.]+)\.+ (.+)", line)):
            raise ValueError(f"Invalid MKA counter: {line}")
        if row[1] == '"Distributed SAK"':
            field = previous + "_distributed_sak"
        else:
            field = re.sub("[^a-z0-9]+", "_", row[1].lower()).strip("_")
        add_field(counters, schema, field, row[2], line)
        previous = field
    return counters


def _statistics(rows: list[str]) -> Statistics:
    result: dict[str, object] = {}
    for header, body in blocks(rows, "|".join(_SECTIONS)):
        key = _SECTIONS[header[0]]
        schema = Statistics.__annotations__[key]
        insert(result, key, _counters(schema, body), header[0])
    return cast(Statistics, result)


@register(
    OS.CISCO_NXOS,
    "show macsec mka statistics interface "
    rf"(?P<interface>(?!.*[|]){INTERFACE_ARGUMENT})",
    doc_template="show macsec mka statistics interface <interface>",
)
@register(OS.CISCO_NXOS, "show macsec mka statistics")
class ShowMacsecMkaStatisticsParser(
    BaseParser[ShowMacsecMkaStatisticsResult, "ShowMacsecMkaStatisticsResultWithNulls"]
):
    """Parse show macsec mka statistics on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MACSEC, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacsecMkaStatisticsResult:
        """Read the CLI output."""
        result = ShowMacsecMkaStatisticsResult()
        rows = (line for line in lines(output) if not re.fullmatch("=+", line))
        for header, body in blocks(rows, _SCOPE):
            stats = _statistics(body)
            if header["port"]:
                name = interface_name(header["port"], header[0])
                port = result.setdefault("interfaces", {}).setdefault(name, {})
                if header["ckn"]:
                    insert(
                        port.setdefault("per_ca", {}), header["ckn"], stats, header[0]
                    )
                else:
                    check_new(port, "session", header[0])
                    port["session"] = stats
            elif header[0] == "MKA Global Statistics":
                check_new(result, "global_statistics", header[0])
                result["global_statistics"] = stats
            else:
                check_new(result, "error_counter_totals", header[0])
                result["error_counter_totals"] = stats
        return result
