"""Parser for 'show macsec mka statistics interface' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._macsec import counters, statistics_sections
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_macsec_mka_statistics_interface import (
        MacsecMkaStatisticsResultWithNulls,
    )


class SessionStatistics(TypedDict, total=False):
    """Session-level statistics."""

    link_secured_uptime: str
    session_uptime: str
    sak_rekey_count_ha: int
    sak_rekey_count: int
    last_sak_an: int
    last_sak_install_time: str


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


class MkpduTransmitted(TypedDict, total=False):
    """MKPDU transmitted counters."""

    total: int
    distributed_sak: int
    distributed_cak: int
    distributed_ppk: int
    ppk_capable: int


class MkpduReceived(TypedDict, total=False):
    """MKPDU validated and received counters."""

    total: int
    distributed_sak: int
    distributed_cak: int
    distributed_ppk: int
    ppk_capable: int


class MkpduStatistics(TypedDict, total=False):
    """MKPDU statistics."""

    transmitted: MkpduTransmitted
    received: MkpduReceived


class CaMkpduFailures(TypedDict, total=False):
    """CA MKPDU failure counters."""

    rx_validation_icv: int
    rx_packet_validation: int
    rx_bad_peer_mn: int
    rx_non_recent_peerlist_mn: int
    rx_drop_sakuse_kn_mismatch: int
    rx_drop_sakuse_rx_not_set: int
    rx_drop_sakuse_key_mi_mismatch: int
    rx_drop_sakuse_an_not_in_use: int
    rx_drop_sakuse_ks_rx_tx_not_set: int


class CaPpkFailures(TypedDict, total=False):
    """CA PPK failure counters."""

    ppk_id_nak: int
    ppk_id_null: int
    ppk_id_mismatched: int
    ppk_request_timeout: int
    ppk_tuple_failure: int
    ppk_retrieval_failure: int
    ppk_retry_failure: int
    ppk_tid_mismatch: int
    ppk_identity_not_found: int
    ppk_aipc_conn_down_fail: int


class MkaIdbStatistics(TypedDict, total=False):
    """MKA IDB statistics."""

    mkpdus_tx_success: int
    mkpdus_tx_fail: int
    mkpdus_tx_pkt_build_fail: int
    mkpdus_no_tx_on_intf_down: int
    mkpdus_no_rx_on_intf_down: int
    mkpdus_rx_ca_not_found: int
    mkpdus_rx_error: int
    mkpdus_rx_success: int
    mkpdus_rx_invalid_length: int
    mkpdus_rx_invalid_ckn: int
    mkpdus_rx_force_suspended: int
    mkpdus_tx_force_suspended: int


class MkpduFailures(TypedDict, total=False):
    """MKPDU failure counters."""

    rx_validation_icv: int
    rx_packet_validation: int
    rx_bad_peer_mn: int
    rx_non_recent_peerlist_mn: int
    rx_drop_sakuse_kn_mismatch: int
    rx_drop_sakuse_rx_not_set: int
    rx_drop_sakuse_key_mi_mismatch: int
    rx_drop_sakuse_an_not_in_use: int
    rx_drop_sakuse_ks_rx_tx_not_set: int
    rx_drop_packet_ethertype_mismatch: int
    rx_drop_packet_source_mac_null: int
    rx_drop_packet_destination_mac_null: int
    rx_drop_packet_payload_null: int


class SakFailures(TypedDict, total=False):
    """SAK failure counters."""

    sak_generation: int
    hash_key_generation: int
    sak_encryption_wrap: int
    sak_decryption_unwrap: int


class PpkFailures(TypedDict, total=False):
    """PPK failure counters."""

    ppk_id_nak: int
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

    ick_derivation: int
    kek_derivation: int
    invalid_peer_macsec_capability: int


class MacsecFailures(TypedDict, total=False):
    """MACsec failure counters."""

    rx_sc_creation: int
    tx_sc_creation: int
    rx_sa_installation: int
    tx_sa_installation: int


class SessionCaFailures(TypedDict, total=False):
    """Session-level failures preceding the interface block."""

    invalid_peer_macsec_capability: int


class MacsecMkaStatisticsResult(TypedDict, total=False):
    """Schema for 'show macsec mka statistics interface' parsed output."""

    interface: str
    reauthentication_attempts: int
    session_statistics: SessionStatistics
    ca_statistics: CaStatistics
    sa_statistics: SaStatistics
    mkpdu_statistics: MkpduStatistics
    session_ca_failures: SessionCaFailures
    ca_mkpdu_failures: CaMkpduFailures
    ca_ppk_failures: CaPpkFailures
    mka_idb_statistics: MkaIdbStatistics
    mkpdu_failures: MkpduFailures
    sak_failures: SakFailures
    ppk_failures: PpkFailures
    ca_failures: CaFailures
    macsec_failures: MacsecFailures


_INTERFACE = re.compile(
    r"MKA Statistics for (?:Session on )?interface\s+\((\S+)\)", re.I
)
_REAUTH = re.compile(r"Reauthentication Attempts\.+\s*(\d+)", re.I)


def _session_statistics(section: dict[str, str]) -> dict[str, int | str]:
    """Keep the last SAK data separate from the uptime fields."""
    values: dict[str, int | str] = {**counters(section, SessionStatistics)}
    if "an" in section:
        values["last_sak_an"] = int(section["an"])
    if "sa_install_time" in section:
        values["last_sak_install_time"] = section["sa_install_time"]
    for field in ("link_secured_uptime", "session_uptime"):
        if field in section:
            values[field] = " ".join(section[field].split())
    return values


def _packet_counts(sections: dict[str, dict[str, str]]) -> dict[str, dict[str, int]]:
    packets = {}
    if "tx" in sections:
        packets["transmitted"] = counters(sections["tx"], MkpduTransmitted)
    if "rx" in sections:
        packets["received"] = counters(sections["rx"], MkpduReceived)
    return packets


def _parse_sections(sections: dict[str, dict[str, str]]) -> dict[str, object]:
    """Translate known section labels into the existing result fields."""
    result: dict[str, object] = {}
    for name, section in sections.items():
        if name == "session_statistics":
            if session := _session_statistics(section):
                result[name] = session
        elif name in MacsecMkaStatisticsResult.__annotations__ and section:
            schema = MacsecMkaStatisticsResult.__annotations__[name]
            prefix = "mkpdu_" if name.endswith("mkpdu_failures") else ""
            if values := counters(section, schema, prefix):
                result[name] = values

    if packets := _packet_counts(sections):
        result["mkpdu_statistics"] = packets
    return result


@register(
    OS.CISCO_IOSXR, r"show macsec mka interface statistics interface (?P<interface>\S+)"
)
@register(OS.CISCO_IOSXR, r"show macsec mka statistics interface (?P<interface>\S+)")
class ShowMacsecMkaStatisticsInterfaceParser(
    BaseParser[MacsecMkaStatisticsResult, "MacsecMkaStatisticsResultWithNulls"]
):
    """Parse session and interface MKA statistics, including IDB-only replies."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MACSEC, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> MacsecMkaStatisticsResult:
        """Distinguish session failures from the interface failure totals."""
        sections = statistics_sections(re.sub(r"\n[ \t]*seconds\b", " seconds", output))
        result = _parse_sections(sections)
        if match := _REAUTH.search(output):
            result["reauthentication_attempts"] = int(match[1])
        if not result:
            raise ValueError("No MKA interface statistics")
        if match := _INTERFACE.search(output):
            result["interface"] = canonical_interface_name(match[1], os=OS.CISCO_IOSXR)
        return cast(MacsecMkaStatisticsResult, result)
