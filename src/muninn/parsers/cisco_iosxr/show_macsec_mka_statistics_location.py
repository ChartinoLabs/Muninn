"""Parser for 'show macsec mka statistics location' command on Cisco IOS-XR."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._macsec import counters, statistics_sections
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_macsec_mka_statistics_location import (
        ShowMacsecMkaStatisticsLocationResultWithNulls,
    )


class MkaSessionTotals(TypedDict, total=False):
    """MKA session total counters."""

    secured: int
    reauthentication_attempts: int
    deleted_secured: int
    keepalive_timeouts: int


class CaStatistics(TypedDict, total=False):
    """CA (Connectivity Association) statistics."""

    pairwise_caks_derived: int
    pairwise_cak_rekeys: int
    group_caks_generated: int
    group_caks_received: int


class SaStatistics(TypedDict, total=False):
    """SA (Security Association) statistics."""

    saks_generated: int
    saks_rekeyed: int
    saks_received: int
    sak_responses_received: int
    ppk_tuple_generated: int
    ppk_retrieved: int


class MkpduRxStatistics(TypedDict, total=False):
    """MKPDU receive sub-statistics."""

    distributed_sak: int
    distributed_cak: int
    distributed_ppk: int
    ppk_capable: int


class MkpduTxStatistics(TypedDict, total=False):
    """MKPDU transmit sub-statistics."""

    distributed_sak: int
    distributed_cak: int
    distributed_ppk: int
    ppk_capable: int


class MkpduStatistics(TypedDict, total=False):
    """MKPDU statistics."""

    validated_and_rx: int
    rx: MkpduRxStatistics
    transmitted: int
    tx: MkpduTxStatistics


class SessionFailures(TypedDict, total=False):
    """Session failure counters."""

    bring_up_failures: int
    reauthentication_failures: int
    duplicate_auth_mgr_handle: int


class SakFailures(TypedDict, total=False):
    """SAK failure counters."""

    sak_generation: int
    hash_key_generation: int
    sak_encryption_wrap: int
    sak_decryption_unwrap: int
    sak_cipher_mismatch: int


class PpkFailures(TypedDict, total=False):
    """PPK failure counters."""

    ppk_id_nak: int
    ppk_id_expired: int
    ppk_id_null_received: int
    ppk_id_mismatched: int
    ppk_request_timeout: int
    ppk_tuple_failure: int
    ppk_retrieval_failure: int
    ppk_retry_failure: int
    ppk_tid_mismatch: int
    ppk_identity_not_found: int
    ppk_hash_key_generation: int
    ppk_id_encryption_wrap: int
    ppk_id_decryption_unwrap: int
    ppk_aipc_conn_down_fail: int


class CaFailures(TypedDict, total=False):
    """CA failure counters."""

    group_cak_generation: int
    group_cak_encryption_wrap: int
    group_cak_decryption_unwrap: int
    pairwise_cak_derivation: int
    ckn_derivation: int
    ick_derivation: int
    kek_derivation: int
    invalid_peer_macsec_capability: int


class MacsecFailures(TypedDict, total=False):
    """MACsec failure counters."""

    rx_sc_creation: int
    tx_sc_creation: int
    rx_sa_installation: int
    tx_sa_installation: int


class MkpduFailures(TypedDict, total=False):
    """MKPDU failure counters."""

    mkpdu_tx: int
    mkpdu_rx_icv_validation: int
    mkpdu_rx_packet_validation: int
    mkpdu_rx_bad_peer_mn: int
    mkpdu_rx_non_recent_peerlist_mn: int
    mkpdu_rx_drop_sakuse_kn_mismatch: int
    mkpdu_rx_drop_sakuse_rx_not_set: int
    mkpdu_rx_drop_sakuse_key_mi_mismatch: int
    mkpdu_rx_drop_sakuse_an_not_in_use: int
    mkpdu_rx_drop_sakuse_ks_rx_tx_not_set: int


class IoxGlobalStatistics(TypedDict, total=False):
    """IOX global statistics."""

    mkpdus_rx_idb_not_found: int
    mkpdus_rx_invalid_ckn: int
    mkpdus_tx_invalid_idb: int
    mkpdus_tx_pkt_build_fail: int


class MkaGlobalStatistics(TypedDict, total=False):
    """Top-level MKA global statistics structure."""

    session_totals: MkaSessionTotals
    ca_statistics: CaStatistics
    sa_statistics: SaStatistics
    mkpdu_statistics: MkpduStatistics


class MkaErrorCounters(TypedDict, total=False):
    """Top-level MKA error counters structure."""

    session_failures: SessionFailures
    sak_failures: SakFailures
    ppk_failures: PpkFailures
    ca_failures: CaFailures
    macsec_failures: MacsecFailures
    mkpdu_failures: MkpduFailures


class ShowMacsecMkaStatisticsLocationResult(TypedDict, total=False):
    """Schema for 'show macsec mka statistics location' parsed output."""

    mka_global_statistics: MkaGlobalStatistics
    mka_error_counters: MkaErrorCounters
    iox_global_statistics: IoxGlobalStatistics


def _packet_counts(sections: dict[str, dict[str, str]]) -> dict[str, object]:
    """Keep MKA directions distinct when the device reverses their order."""
    result: dict[str, object] = {}
    for direction, total, schema in (
        ("rx", "validated_and_rx", MkpduRxStatistics),
        ("tx", "transmitted", MkpduTxStatistics),
    ):
        if section := sections.get(direction):
            result[total] = int(section["total"])
            if values := counters(section, schema):
                result[direction] = values
    return result


def _groups(
    sections: dict[str, dict[str, str]],
) -> tuple[dict[str, object], dict[str, object]]:
    totals: dict[str, object] = {}
    errors: dict[str, object] = {}
    for name, section in sections.items():
        name = name.removeprefix("mka_")
        if name in MkaGlobalStatistics.__annotations__:
            if values := counters(section, MkaGlobalStatistics.__annotations__[name]):
                totals[name] = values
        elif name in MkaErrorCounters.__annotations__:
            if values := counters(section, MkaErrorCounters.__annotations__[name]):
                errors[name] = values
    if packets := _packet_counts(sections):
        totals["mkpdu_statistics"] = packets
    return totals, errors


@register(OS.CISCO_IOSXR, r"show macsec mka statistics location (?P<location>\S+)")
class ShowMacsecMkaStatisticsLocationParser(
    BaseParser[
        ShowMacsecMkaStatisticsLocationResult,
        "ShowMacsecMkaStatisticsLocationResultWithNulls",
    ]
):
    """Parse MKA totals and errors for a node."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MACSEC, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacsecMkaStatisticsLocationResult:
        """Recognize optional error sections and retain actual zero counters."""
        sections = statistics_sections(output)
        totals, errors = _groups(sections)
        result: dict[str, object] = {}
        if totals:
            result["mka_global_statistics"] = totals
        if errors:
            result["mka_error_counters"] = errors
        if iox := counters(
            sections.get("iox_global_statistics", {}), IoxGlobalStatistics
        ):
            result["iox_global_statistics"] = iox
        if not result:
            raise ValueError("No MKA location statistics")
        return cast(ShowMacsecMkaStatisticsLocationResult, result)
