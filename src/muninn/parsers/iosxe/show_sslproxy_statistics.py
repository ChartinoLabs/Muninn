"""Parse IOS-XE show sslproxy statistics output."""

from typing import (
    TYPE_CHECKING,
    ClassVar,
    NotRequired,
    TypedDict,
    cast,
    get_type_hints,
    is_typeddict,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._appqoe import banner, counters, field_name
from ._fields import add, blocks

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sslproxy_statistics import (
        ShowSslproxyStatisticsResultWithNulls,
    )


class ConnectionStatistics(TypedDict):
    """Connection Statistics."""

    total_connections: NotRequired[int]
    proxied_connections: NotRequired[int]
    non_proxied_connections: NotRequired[int]
    clear_connections: NotRequired[int]
    active_proxied_connections: NotRequired[int]
    active_non_proxied_connections: NotRequired[int]
    active_clear_connections: NotRequired[int]
    max_conc_proxied_connections: NotRequired[int]
    max_conc_non_proxied_connections: NotRequired[int]
    max_conc_clear_connections: NotRequired[int]
    tunneled_proxied_connections: NotRequired[int]
    tunneled_non_proxied_connections: NotRequired[int]
    active_tunneled_proxied_flows: NotRequired[int]
    active_tunneled_non_proxied_flows: NotRequired[int]
    max_conc_tunneled_proxied_flows: NotRequired[int]
    max_conc_tunneled_non_proxied_flows: NotRequired[int]
    ssl_encrypted_marked_non_ssl_flows: NotRequired[int]
    total_closed_connections: NotRequired[int]


class NonProxiedConnectionReasons(TypedDict):
    """Non Proxied Connection Reasons."""

    unsupported_cipher: NotRequired[int]
    unsupported_ssl_version: NotRequired[int]
    non_ssl_traffic: NotRequired[int]
    memory_allocation_failure: NotRequired[int]
    memory_access_failure: NotRequired[int]
    handshake_unsupported: NotRequired[int]
    ssl_parse_failure: NotRequired[int]
    ssl_error: NotRequired[int]
    unexpected_packet: NotRequired[int]
    ism_state_error: NotRequired[int]
    exception: NotRequired[int]
    endpoint_alert: NotRequired[int]
    fin_rst_received_during_handshake: NotRequired[int]
    pushdown_by_sc: NotRequired[int]
    ism_flow_create_failure: NotRequired[int]
    pushdown_default: NotRequired[int]


class DroppedConnectionReasons(TypedDict):
    """Dropped Connection Reasons."""

    unsupported_ssl_version: NotRequired[int]
    unsupported_cipher: NotRequired[int]
    untrusted_certificate: NotRequired[int]
    unable_to_get_proxy_certificate: NotRequired[int]
    expired_certificate: NotRequired[int]
    ocsp_cert_verification_failure: NotRequired[int]
    handshake_unsupported: NotRequired[int]
    endpoint_alert: NotRequired[int]
    fin_rst_received_during_handshake: NotRequired[int]
    read_in_invalid_state: NotRequired[int]
    invalid_fsm_event_received: NotRequired[int]
    invalid_msg_type_rcvd_from_ism_de: NotRequired[int]
    event_received_in_wrong_state: NotRequired[int]
    ism_key_packet_send_fail: NotRequired[int]
    ism_flow_create_failure: NotRequired[int]
    failed_to_load_key_in_de: NotRequired[int]
    invalid_peer_segment: NotRequired[int]
    fail_to_get_orig_ch_during_pushdown: NotRequired[int]
    decrypt_encrypt_failure: NotRequired[int]
    rst_rcvd_during_ps_pc_key_pending: NotRequired[int]
    no_ssl_record_in_flow_segment: NotRequired[int]
    memory_allocation_failure: NotRequired[int]
    memory_access_failure: NotRequired[int]
    abort_on_ssl_parse_failure: NotRequired[int]
    invalid_ssl_record_header: NotRequired[int]
    unable_to_send_hs_message_to_ism: NotRequired[int]
    fail_to_get_memory_from_pool_in_ism: NotRequired[int]
    failed_to_save_orig_client_hello: NotRequired[int]


class AlertCounts(TypedDict):
    """Alerts by direction."""

    c2s: NotRequired[int]
    s2c: NotRequired[int]


class C2s(TypedDict):
    """Client-to-server connection closures."""

    fin_received_at_ps: NotRequired[int]
    fin_rec_after_ssl_handshake_at_ps: NotRequired[int]
    fin_rec_during_ssl_handshake_at_ps: NotRequired[int]
    fin_rec_for_non_ssl_conn_at_ps: NotRequired[int]
    fin_sent_to_sc_from_ps: NotRequired[int]
    fin_received_at_pc_from_sc: NotRequired[int]
    fin_sent_to_server: NotRequired[int]
    rst_generated_by_ps: NotRequired[int]
    rst_received_at_ps: NotRequired[int]
    rst_sent_to_sc_from_ps: NotRequired[int]
    rst_received_at_pc_from_sc: NotRequired[int]
    rst_sent_to_server: NotRequired[int]
    close_notify_received_at_ps: NotRequired[int]
    close_notify_fin_sent_to_sc_from_ps: NotRequired[int]
    close_notify_fin_rec_at_pc_from_sc: NotRequired[int]
    close_notify_sent_to_server: NotRequired[int]


class S2c(TypedDict):
    """Server-to-client connection closures."""

    fin_received_at_pc: NotRequired[int]
    fin_rec_after_ssl_handshake_at_pc: NotRequired[int]
    fin_rec_during_ssl_handshake_at_pc: NotRequired[int]
    fin_rec_for_non_ssl_conn_at_pc: NotRequired[int]
    fin_sent_to_sc_from_pc: NotRequired[int]
    fin_received_at_ps_from_sc: NotRequired[int]
    fin_sent_to_client: NotRequired[int]
    rst_generated_by_pc: NotRequired[int]
    rst_received_at_pc: NotRequired[int]
    rst_sent_to_sc_from_pc: NotRequired[int]
    rst_received_at_ps_from_sc: NotRequired[int]
    rst_sent_to_client: NotRequired[int]
    close_notify_received_at_pc: NotRequired[int]
    close_notify_fin_sent_to_sc_from_pc: NotRequired[int]
    close_notify_fin_rec_at_ps_from_sc: NotRequired[int]
    close_notify_sent_to_client: NotRequired[int]


class ConnectionClosureStatistics(TypedDict):
    """Connection Closure Statistics."""

    c2s: NotRequired[C2s]
    s2c: NotRequired[S2c]


class ProxyCounts(TypedDict):
    """Proxy client or server counters."""

    lwssl_flow_create: NotRequired[int]
    lwssl_flow_delete: NotRequired[int]
    lfs_mem_alloc_failure: NotRequired[int]
    fin_generated_by_sc: NotRequired[int]
    rst_generated_by_sc: NotRequired[int]
    close_notify_sent: NotRequired[int]


class Ism(TypedDict):
    """ISM."""

    ism_flow_create: NotRequired[int]
    ism_flow_delete: NotRequired[int]
    ism_fifo_enqueue_failed: NotRequired[int]
    ism_sem_post_failed: NotRequired[int]
    lwssl_failed_to_send_msg: NotRequired[int]
    lwssl_mem_alloc_failed_for_ism_msg: NotRequired[int]


class ResourceManager(TypedDict):
    """Resource Manager."""

    session_alloc_success: NotRequired[int]
    session_alloc_failures: NotRequired[int]
    session_free_success: NotRequired[int]
    session_free_failures: NotRequired[int]


class OcspCounts(TypedDict):
    """OCSP application or client counters."""

    ocsp_requests: NotRequired[int]
    ocsp_responses: NotRequired[int]
    ocsp_timeouts: NotRequired[int]
    ocsp_failures: NotRequired[int]
    ocsp_good_responses: NotRequired[int]
    ocsp_revoked_responses: NotRequired[int]
    ocsp_unknown_responses: NotRequired[int]
    ocsp_internal_errors: NotRequired[int]


class OcspStatistics(TypedDict):
    """OCSP Statistics."""

    app_statistics: NotRequired[OcspCounts]
    client_statistics: NotRequired[OcspCounts]


class OcspStapling(TypedDict):
    """OCSP Stapling."""

    ocsp_stapling_requests: NotRequired[int]
    ocsp_stapling_responses: NotRequired[int]
    ocsp_stapling_valid_responses: NotRequired[int]
    ocsp_stapling_revoked_responses: NotRequired[int]
    ocsp_stapling_unknown_responses: NotRequired[int]
    ocsp_response_validation_failure: NotRequired[int]


class FlowRequestedSslTlsVersion(TypedDict):
    """Flow Requested SSL TLS Version."""

    ssl_v2_flows: NotRequired[int]
    ssl_v3_flows: NotRequired[int]
    tls_1_0_flows: NotRequired[int]
    tls_1_1_flows: NotRequired[int]
    tls_1_2_flows: NotRequired[int]
    tls_1_3_flows: NotRequired[int]


class FlowSelectedSslTlsVersion(TypedDict):
    """Flow Selected SSL TLS Version."""

    tls_1_0_flows: NotRequired[int]
    tls_1_1_flows: NotRequired[int]
    tls_1_2_flows: NotRequired[int]
    tls_1_3_flows: NotRequired[int]


class ClientHelloExtensions(TypedDict):
    """Client Hello Extensions."""

    pushdown: NotRequired[int]
    bypass: NotRequired[int]
    strip: NotRequired[int]
    process: NotRequired[int]


class SslHandshakeStatistics(TypedDict):
    """SSL Handshake Statistics."""

    ssl_handshakes_started: NotRequired[int]
    ssl_handshakes_completed: NotRequired[int]
    full_ssl_handshakes: NotRequired[int]
    ssl_renegotiation: NotRequired[int]
    ssl_resumption: NotRequired[int]
    ssl_resumption_session_id: NotRequired[int]
    ssl_resumption_session_tkt: NotRequired[int]
    ssl_fallback_to_full_hs: NotRequired[int]
    ssl_failed_renego: NotRequired[int]
    ssl_server_cert_validation_reqs: NotRequired[int]
    ssl_server_cert_validation_success: NotRequired[int]
    server_cert_verify_failed_expired: NotRequired[int]
    server_cert_verify_failed_untrusted: NotRequired[int]
    ssl_client_cert_validation_reqs: NotRequired[int]
    ssl_client_cert_validation_success: NotRequired[int]
    client_cert_verify_failed_expired: NotRequired[int]
    client_cert_verify_failed_untrusted: NotRequired[int]
    revocation_check_requests: NotRequired[int]
    revocation_check_good_response: NotRequired[int]
    ssl_cert_validation_success: NotRequired[int]
    ssl_cert_validation_reqs: NotRequired[int]
    cert_validation_failures: NotRequired[int]


class SslStatistics(TypedDict):
    """SSL Statistics."""

    flow_requested_ssl_tls_version: NotRequired[FlowRequestedSslTlsVersion]
    flow_selected_ssl_tls_version: NotRequired[FlowSelectedSslTlsVersion]
    client_hello_extensions: NotRequired[ClientHelloExtensions]
    ssl_handshake_statistics: NotRequired[SslHandshakeStatistics]


class Drop(TypedDict):
    """Drop."""

    expired_certificate: NotRequired[int]
    failure_mode: NotRequired[int]
    unknown_status: NotRequired[int]
    unsupported_cipher_suites: NotRequired[int]
    unsupported_protocol_versions: NotRequired[int]
    untrusted_certificate: NotRequired[int]


class Decrypt(TypedDict):
    """Decrypt."""

    expired_certificate: NotRequired[int]
    failure_mode: NotRequired[int]
    unknown_status: NotRequired[int]
    untrusted_certificate: NotRequired[int]


class NoDecrypt(TypedDict):
    """No Decrypt."""

    unsupported_cipher_suites: NotRequired[int]
    unsupported_protocol_versions: NotRequired[int]


class PolicyStatistics(TypedDict):
    """Policy Statistics."""

    drop: NotRequired[Drop]
    decrypt: NotRequired[Decrypt]
    no_decrypt: NotRequired[NoDecrypt]


class ProxyServerPackets(TypedDict):
    """Proxy Server Packets."""

    from_client: NotRequired[int]
    to_sc: NotRequired[int]
    from_sc: NotRequired[int]
    to_client: NotRequired[int]


class ProxyClientPackets(TypedDict):
    """Proxy Client Packets."""

    from_server: NotRequired[int]
    to_sc: NotRequired[int]
    from_sc: NotRequired[int]
    to_server: NotRequired[int]


class PacketCounts(TypedDict):
    """Packet Counts."""

    proxy_server: NotRequired[ProxyServerPackets]
    proxy_client: NotRequired[ProxyClientPackets]


class DroppedPackets(TypedDict):
    """Dropped Packets."""

    c2s_wcapi_deny_packet: NotRequired[int]
    s2c_wcapi_deny_packet: NotRequired[int]


class ShowSslproxyStatisticsResult(TypedDict):
    """SSL proxy statistics by section."""

    connection_statistics: NotRequired[ConnectionStatistics]
    non_proxied_connection_reasons: NotRequired[NonProxiedConnectionReasons]
    dropped_connection_reasons: NotRequired[DroppedConnectionReasons]
    alert_generated: NotRequired[AlertCounts]
    alert_received: NotRequired[AlertCounts]
    connection_closure_statistics: NotRequired[ConnectionClosureStatistics]
    proxy_server: NotRequired[ProxyCounts]
    proxy_client: NotRequired[ProxyCounts]
    ism: NotRequired[Ism]
    resource_manager: NotRequired[ResourceManager]
    ocsp_statistics: NotRequired[OcspStatistics]
    ocsp_stapling: NotRequired[OcspStapling]
    ssl_statistics: NotRequired[SslStatistics]
    policy_statistics: NotRequired[PolicyStatistics]
    packet_counters: NotRequired[PacketCounts]
    clear_packets: NotRequired[PacketCounts]
    dropped_packets: NotRequired[DroppedPackets]


def _sections(
    rows: list[str], schema: type, *, nested: bool = False
) -> dict[str, object]:
    """Distinguish section headings from counters even without indentation."""
    sections: dict[str, object] = {}
    types = get_type_hints(schema)
    # SSL Statistics also uses colons on its subheadings. Match only
    # headings belonging to this level, including "Non-proxied ...".
    names = "|".join(name.replace("_", r"[\s/-]+") for name in types)
    heading = rf"(?i)({names}):" + ("?" if nested else "")
    for row, body in blocks(rows, heading):
        name = field_name(row[1])
        child = types.get(name)
        if child is None or not body:
            raise ValueError(f"Unexpected or empty SSL proxy section: {row[0]}")
        if any(is_typeddict(t) for t in get_type_hints(child).values()):
            entry = _sections(body, child, nested=True)
        else:
            entry = counters(body, child)
        add(sections, name, entry, row[0])
    if not sections:
        raise ValueError("No SSL proxy statistics")
    return sections


@register(OS.CISCO_IOSXE, "show sslproxy statistics")
class ShowSslproxyStatisticsParser(
    BaseParser[ShowSslproxyStatisticsResult, "ShowSslproxyStatisticsResultWithNulls"]
):
    """Parse show sslproxy statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SDWAN, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSslproxyStatisticsResult:
        """Read show sslproxy statistics output."""
        lines = banner(output, cls.command, "SSL Proxy Statistics")
        return cast(
            ShowSslproxyStatisticsResult,
            _sections(list(lines.rows), ShowSslproxyStatisticsResult),
        )
