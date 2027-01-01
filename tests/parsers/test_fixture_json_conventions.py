"""Conventions for ``expected.json`` parser fixtures.

Muninn prefers keyed dicts over lists of dicts when a natural identifier exists, and
discourages composite string keys (see ``docs/01-design-principles.md`` section 4,
**Nested keys vs. composite string keys**). This module enforces structural rules for
new and changed fixtures.

Full-file exemptions are paths (relative to ``tests/parsers/``):

- ``_LIST_OF_DICTS_EXEMPT_EXPECTED_FILES`` — list-of-dicts convention only.
- ``_PIPE_IN_DICT_KEY_EXEMPT_EXPECTED_FILES`` — pipe-in-key convention only (independent
  of the list above).

Use the OS section headers and optional trailing ``# ...`` comments on individual lines
to record why a fixture is exempt.
"""

import json
from pathlib import Path

import pytest

JsonPath = tuple[str | int, ...]


def _path_to_json_pointer(path: JsonPath) -> str:
    r"""Encode a tuple path as RFC 6901 JSON Pointer (``/a/0/b``; root is ``""``)."""
    if not path:
        return ""
    parts: list[str] = []
    for seg in path:
        if isinstance(seg, int):
            parts.append(str(seg))
        else:
            s = str(seg).replace("~", "~0").replace("/", "~1")
            parts.append(s)
    return "/" + "/".join(parts)


def _find_list_of_dict_paths(obj: object, path: JsonPath = ()) -> list[JsonPath]:
    """Return paths to every non-empty list whose items are all dicts."""
    found: list[JsonPath] = []
    if isinstance(obj, list):
        if len(obj) >= 1 and all(isinstance(x, dict) for x in obj):
            found.append(path)
        for i, item in enumerate(obj):
            found.extend(_find_list_of_dict_paths(item, path + (i,)))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                msg = f"Expected string dict keys in JSON, got {type(k).__name__}"
                raise TypeError(msg)
            found.extend(_find_list_of_dict_paths(v, path + (k,)))
    return found


def _find_dict_key_paths_with_pipe(obj: object, path: JsonPath = ()) -> list[JsonPath]:
    """Paths to dict keys containing ``|`` (composite-key smell)."""
    found: list[JsonPath] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                msg = f"Expected string dict keys in JSON, got {type(k).__name__}"
                raise TypeError(msg)
            child_path = path + (k,)
            if "|" in k:
                found.append(child_path)
            found.extend(_find_dict_key_paths_with_pipe(v, child_path))
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            found.extend(_find_dict_key_paths_with_pipe(item, path + (i,)))
    return found


PARSERS_TEST_DIR = Path(__file__).parent


# Seeded legacy fixtures: structural conventions in docs/01-design-principles.md §4.
# Add new paths only when refactoring the parser output is out of scope; prefer fixing
# the schema instead.
_LIST_OF_DICTS_EXEMPT_EXPECTED_FILES: frozenset[str] = frozenset(
    {
        # ProCurve paths can share a destination and omit both gateway and VLAN.
        "hp_procurve/show_ip_route/001_paths/expected.json",
        # A routing instance repeats ARP bindings with different row numbers.
        "ruckus_fastiron/show_arp/003_instance/expected.json",
        # OneOS 5 prints ordered filter rules without sequence numbers.
        "oneaccess_oneos/show_ip_access-lists/001_oneos5/expected.json",
        "oneaccess_oneos/show_ip_as-path-access-list/001_oneos5/expected.json",
        # ISDN virtual LED columns are positional and have no port labels.
        "oneaccess_oneos/show_isdn_led-status/002_plug212/expected.json",
        # Settings shared by an IKE peer's SAs. Their only identifiers change on rekey.
        "iosxe/show_crypto_ikev2_session/001_paired_selectors/expected.json",
        "iosxe/show_crypto_ikev2_session/002_separate_selectors/expected.json",
        "iosxe/show_crypto_ikev2_session/003_child_details/expected.json",
        "iosxe/show_crypto_ikev2_session/004_ipv6_pqc/expected.json",
        "iosxe/show_crypto_ikev2_session/005_inside_vrf/expected.json",
        "iosxe/show_crypto_isakmp_sa_detail/001_ipv4/expected.json",
        "iosxe/show_crypto_isakmp_sa_detail/002_two_sas_one_peer/expected.json",
        "iosxe/show_crypto_isakmp_sa_detail/003_deleted_sa/expected.json",
        # EXOS display names can repeat and are truncated to eight characters.
        "extreme_exos/show_ports_information/001_legacy/expected.json",
        "extreme_exos/show_ports_information/002_stack/expected.json",
        "extreme_exos/show_ports_information/003_lanes/expected.json",
        "extreme_exos/show_ports_information_port-number/001_stack/expected.json",
        "extreme_exos/show_ports_information_port-number/002_lanes/expected.json",
        "extreme_exos/show_ports_information_port-number/003_legacy/expected.json",
        # SmartAX can print several VLAN rules per port without a rule ID.
        "huawei_smartax/display_ont_port_vlan_0_1_byport_eth_0/"
        "001_translation/expected.json",
        "huawei_smartax/display_ont_port_vlan_0_1_byvlan_0/001_qinq/expected.json",
        # FortiOS traffic events have a display order and can repeat a log ID.
        "fortinet_fortios/execute_log_display/001_traffic/expected.json",
        # Paths can share an outgoing interface, and connected paths lack a gateway.
        "fortinet_fortios/get_router_info_routing-table_all/001_multipath/expected.json",
        # Elections are ordered. Reports lack indexes and can share masked serials.
        "fortinet_fortios/get_system_ha_status/001_legacy/expected.json",
        "fortinet_fortios/get_system_ha_status/003_ha_indexes/expected.json",
        "fortinet_fortios/get_system_ha_status/004_masked/expected.json",
        "fortinet_fortios/get_system_ha_status/005_warnings/expected.json",
        # Disabled and dynamic entries can share a list name and address.
        "mikrotik_routeros/ip_firewall_address-list_print_terse/001_ipv4/expected.json",
        "mikrotik_routeros/ip_firewall_address-list_print_terse/002_ipv6/expected.json",
        # Connections have no printed ID. Ports are protocol dependent.
        "mikrotik_routeros/ip_firewall_connection_print_terse_without-paging/"
        "001_protocols/expected.json",
        # Filter and NAT rules have a meaningful evaluation order and can repeat.
        "mikrotik_routeros/ip_firewall_filter_print_all_without-paging/"
        "001_rules/expected.json",
        "mikrotik_routeros/ip_firewall_nat_print_all_without-paging/"
        "001_rules/expected.json",
        # Multiple paths can share both a destination and a gateway.
        "mikrotik_routeros/ip_route_print_detail/001_paths/expected.json",
        "mikrotik_routeros/ip_route_print_terse/001_ipv6/expected.json",
        "mikrotik_routeros/ip_route_print_terse_without-paging/001_marks/expected.json",
        # Multiple CPU rewrites share the same output port and queue.
        "iosxe/show_platform_hardware_fed_switch_active_forward_last_summary/"
        "001_egress/expected.json",
        # Resource labels can repeat within the same scope with no further ID.
        "iosxe/show_platform_hardware_fed_switch_active_fwd-asic_resource_utilization/"
        "002_scopes/expected.json",
        # DSC transitions share timestamps. RX/TX and debug banks lack lane IDs.
        "iosxe/show_platform_hardware_fed_switch_active_npu_slot_1_port_23_dsc_dump/"
        "001_fec/expected.json",
        "iosxe/show_platform_hardware_fed_switch_active_npu_slot_1_port_3_dsc_dump/"
        "001_registers/expected.json",
        # Log events are ordered and can share a timestamp.
        "mikrotik_routeros/log_print_detail_without-paging/001_events/expected.json",
        # Multiple sessions can share a user and address without a session ID.
        "mikrotik_routeros/user_active_print/001_sessions/expected.json",
        # ACL match keys and actions repeat independently within a rule priority.
        "iosxe/show_platform_hardware_fed_switch_active_fwd-asic_insight_"
        "acl_table_rules_1321/001_match/expected.json",
        "iosxe/show_platform_hardware_fed_switch_active_fwd-asic_insight_"
        "acl_table_rules_1343/001_actions/expected.json",
        # FED truncates distinct BGP causes to the same label within one source.
        "iosxe/show_platform_software_fed_switch_active_punt_asic-cause_brief/"
        "001_sources/expected.json",
        "iosxe/show_platform_software_fed_switch_active_punt_asic-cause_brief/"
        "002_repeated_cause/expected.json",
        "iosxe/show_platform_software_fed_active_punt_asic-cause_brief/"
        "001_no_title/expected.json",
        # ACL OIDs may repeat across ASICs and the ASIC number is optional.
        # FED SDK ACEs have no sequence numbers and can repeat in order.
        "iosxe/show_platform_software_fed_switch_active_acl_info_sdk_detail/001_mac_masks/expected.json",
        "iosxe/show_platform_software_fed_switch_4_acl_info_sdk_detail/001_mirror/expected.json",
        "iosxe/show_platform_software_fed_switch_active_acl_info_sdk_detail/002_asic/expected.json",
        "iosxe/show_platform_software_fed_switch_active_acl_bind_sdk_interface_Vl300_feature_racl_dir_in_detail_asic_0/001_addresses/expected.json",
        "iosxe/show_platform_software_fed_switch_active_acl_bind_sdk_detail/001_ports/expected.json",
        # A FED VACL sequence can expand into several ordered matches.
        "iosxe/show_platform_software_fed_active_acl_info_db_detail/001_legacy/expected.json",
        "iosxe/show_platform_software_fed_switch_active_acl_info_db_detail/001_vacl/expected.json",
        "iosxe/show_platform_software_fed_switch_active_acl_info_db_detail/002_dual_stack/expected.json",
        "iosxe/show_platform_software_fed_switch_active_acl_info_db_detail/003_asics/expected.json",
        # FED QoS meters and ACL entries are ordered and have no unique ID.
        "iosxe/show_platform_software_fed_active_qos_interface_HundredGigE1_0_5_ingress_npd/"
        "001_meters/expected.json",
        "iosxe/show_platform_software_fed_active_qos_interface_FiftyGigE2_0_67_ingress_npd/"
        "001_acls/expected.json",
        "iosxe/show_platform_software_fed_switch_active_qos_interface_hundredGigE_1_0_5_ingress_npd_detailed/"
        "001_markdown/expected.json",
        "iosxe/show_platform_software_fed_active_qos_interface_FiftyGigE6_0_25_ingress_npd_detailed/"
        "001_logical/expected.json",
        "iosxe/show_platform_software_fed_active_qos_interface_TenGigabitEthernet1_0_1_ingress_npd_detailed/"
        "001_ace/expected.json",
        "iosxe/show_platform_software_fed_switch_1_qos_interface_FiftyGigE1_1_1_ingress_npd_detailed/"
        "001_mac/expected.json",
        "iosxe/show_platform_software_fed_active_qos_interface_FiftyGigE2_0_67_ingress_sdk_detailed/"
        "001_nbar/expected.json",
        "iosxe/show_platform_software_fed_switch_active_qos_interface_HundredGigE1_0_5_ingress_sdk_detailed_asic_all/"
        "001_markdown/expected.json",
        "iosxe/show_platform_software_fed_switch_active_qos_interface_Port-channel10_ingress_sdk_detailed_asic_all/"
        "001_profiles/expected.json",
        "iosxe/show_platform_software_fed_switch_active_qos_interface_Hu1_0_5_ingress_sdk_detailed_asic_all/"
        "001_ipv6/expected.json",
        "iosxe/show_platform_software_fed_active_qos_interface_HundredGigE1_0_5_ingress_sdk/"
        "001_ingress/expected.json",
        # Several FED route events can share a timestamp. Keep their log order.
        "iosxe/show_platform_software_fed_switch_active_ipv6_route_2001_10_10_1___detail/"
        "001_lookup/expected.json",
        "iosxe/show_platform_software_fed_switch_active_ipv6_route_vrf_blue_2001_10_10_1___detail/"
        "001_vxlan/expected.json",
        "iosxe/show_platform_software_fed_switch_active_ip_route_vrf_blue_10.10.1.0_detail/"
        "001_vxlan/expected.json",
        "iosxe/show_platform_software_fed_switch_active_ip_route_10.10.1.0_detail/"
        "001_lookup/expected.json",
        # FED NAT ACEs have no sequence ID and their order matters.
        "iosxe/show_platform_software_fed_active_nat_acl/001_global/expected.json",
        "iosxe/show_platform_software_fed_switch_active_nat_acl/001_asic/expected.json",
        # Broadcast and multicast requests can receive repeated replies in order.
        "ios/ping/003_directed_broadcast/expected.json",
        "iosxe/ping_ipv6_FF08__10_GigabitEthernet1_0_1/001_multicast/expected.json",
        # Trace messages are ordered and can share timestamps.
        "iosxe/show_access-session_event-logging_mac_001b.0c18.918d/001_session/expected.json",
        "iosxe/show_logging_process_smd_switch_active_reverse/001_radius/expected.json",
        "iosxe/show_logging_process_ios_module_pki_level_notice/001_pki/expected.json",
        # HA trust rows can repeat the same serial without a role.
        "iosxe/show_license_tech_support/001_stack/expected.json",
        "iosxe/show_license_tech_support/002_compliance/expected.json",
        "iosxe/show_license_tech_support/003_trust/expected.json",
        "iosxe/show_license_tech_support/005_legacy/expected.json",
        "iosxe/show_license_tech_support/006_supervisors/expected.json",
        "iosxe/show_license_tech_support/007_cslu/expected.json",
        # Slow commands can repeat with identical timings and no timestamp.
        "iosxe/show_parser_statistics/001_functions/expected.json",
        "iosxe/show_parser_statistics/002_when/expected.json",
        # Top talkers are ranked flows without a unique identifier.
        "iosxe/show_ip_flow_toptalkers/001_multicast/expected.json",
        # Crypto trace events can repeat at the same timestamp in the same session.
        "iosxe/show_monitor_event-trace_crypto_all_detail/001_traceback/expected.json",
        "iosxe/show_monitor_event-trace_crypto_from-boot/001_sessions/expected.json",
        "iosxe/show_monitor_event-trace_crypto_ikev2_event_all/001_exchanges/expected.json",
        "iosxe/show_monitor_event-trace_crypto_ipsec_event_latest/001_associations/expected.json",
        "iosxe/show_monitor_event-trace_crypto_merged_back_20_detail/001_traceback/expected.json",
        "iosxe/show_monitor_event-trace_crypto_pki_error_all/001_trustpoint/expected.json",
        # A callsite and thread can have multiple stacks with the same tracekey.
        "iosxe/show_platform_software_memory_re_mgr_switch_active_R0_alloc_backtrace/"
        "001_frames/expected.json",
        # Module names can repeat with identical counters and no additional ID.
        "iosxe/show_platform_software_memory_mdt-pubd_RP_active/"
        "001_modules/expected.json",
        "iosxe/show_platform_software_memory_mdt-pubd_switch_active_R0/"
        "001_partial/expected.json",
        "iosxe/show_platform_software_memory_mdt-pubd_RP_active_brief/"
        "001_brief/expected.json",
        # Registration events can share a timestamp and source within an IID.
        "iosxe/show_lisp_server_registration-history/001_events/expected.json",
        "iosxe/show_lisp_0_instance-id_103_ipv4_server_registration-history/001_banner/expected.json",
        "iosxe/show_lisp_instance-id_1_ipv4_server_registration-history/001_timestamps/expected.json",
        # Subscriber history and rule executions are ordered and can repeat.
        "iosxe/show_subscriber_session_all/001_prepaid/expected.json",
        "iosxe/show_subscriber_session_all/003_partial/expected.json",
        "iosxe/show_subscriber_session_detailed/001_dual_stack/expected.json",
        "iosxe/show_subscriber_session_detailed/002_policing/expected.json",
        "iosxe/show_subscriber_session_detailed/003_ipv6/expected.json",
        "iosxe/show_subscriber_session_uid_705_detailed/001_uid/expected.json",
        # Alchemy prints one unnamed column per port in physical order.
        "iosxe/show_controllers_power_inline_module_1/001_alchemy/expected.json",
        # MAC transitions share timestamps. RX, TX, and debug arrays lack IDs.
        "iosxe/show_controllers_ethernet-controller_Gi1_0_24_mac/001_gigabit/expected.json",
        "iosxe/show_controllers_ethernet-controller_Te1_0_1_mac/001_fec/expected.json",
        # Sorted cache flows have no single ID and their ranking is significant.
        "iosxe/show_flow_monitor_M1_cache_filter_interface_input_Gi1_0_13_sort_highest_interface_input_top_2/001_ports/expected.json",
        "iosxe/show_flow_monitor_M1_cache_filter_interface_output_Gi1_0_13_sort_highest_interface_output_top_2/001_output/expected.json",
        "iosxe/show_flow_monitor_M1_cache_filter_interface_input_Gi1_0_13_sort_highest_interface_input_top_2/002_ipv6/expected.json",
        "iosxe/show_flow_monitor_A1_cache_sort_application_name_top_2/001_application/expected.json",
        "iosxe/show_flow_monitor_A1_cache_sort_connection_client_counter_bytes_network_long_top_1/001_connection/expected.json",
        "iosxe/show_flow_monitor_M1_cache_sort_highest_counter_bytes_long_top_5_format_table/001_ipv4/expected.json",
        "iosxe/show_flow_monitor_M1_cache_sort_counter_bytes_layer2_long_top_5_format_table/001_ipv6/expected.json",
        "iosxe/show_flow_monitor_M1_cache_sort_highest_datalink_mac_source_address_input_top_15_format_table/001_input/expected.json",
        "iosxe/show_flow_monitor_M1_cache_sort_lowest_datalink_mac_destination_address_output_top_15_format_table/001_output/expected.json",
        # IPsec message types repeat with distinct counts and no further identifier.
        "iosxe/show_platform_hardware_qfp_active_feature_ipsec_state/001_license/expected.json",
        "iosxe/show_platform_hardware_qfp_active_feature_ipsec_state/002_unlimited/expected.json",
        # The OCE chain has forwarding order but no per-object identifier.
        "iosxe/show_platform_software_evpn_fp_active_encap-oce_index_1_detail/"
        "001_chain/expected.json",
        # The unnumbered dynamic ACL rules have no single flow identifier.
        "iosxe/show_ip_access-lists_R11_dump-reflexive/001_udp/expected.json",
        # Adjacent commands can repeat with identical counts in the CLI log.
        "iosxe/show_logging_onboard_rp_active_clilog/001_repeated/expected.json",
        # Internal CEF output chain steps preserve forwarding order.
        "iosxe/show_ipv6_cef_vrf_red_2001_192_168_1__2_internal/"
        "001_local_eid/expected.json",
        # DHCP trace actions share timestamps and repeat in packet processing order.
        "iosxe/show_platform_dhcpsnooping_client_stats_44AE.25D3.6006/"
        "001_packet_trace/expected.json",
        # Packet processing order matters and the same feature may run repeatedly.
        "iosxe/show_platform_packet-trace_packet_all/001_paths/expected.json",
        "iosxe/show_platform_packet-trace_packet_2/001_egress/expected.json",
        "iosxe/show_platform_packet-trace_packet_3/001_vtcp/expected.json",
        "iosxe/show_platform_packet-trace_packet_0/001_classification/expected.json",
        "iosxe/show_platform_packet-trace_packet_0/002_nat/expected.json",
        # SCB domain rows can repeat, and traffic pairs have no direction labels.
        "iosxe/show_platform_hardware_qfp_active_feature_firewall_datapath_scb_any_any_any_any_any_all_any_detail/001_udp/expected.json",
        "iosxe/show_platform_hardware_qfp_active_feature_firewall_datapath_scb_any_any_any_any_any_all_any_detail/002_icmp/expected.json",
        "iosxe/show_platform_hardware_qfp_active_feature_firewall_datapath_scb_any_any_any_any_any_all_any_detail/003_wrapped_flags/expected.json",
        "iosxe/show_platform_hardware_qfp_active_feature_firewall_datapath_scb_any_any_any_any_any_all_any_detail/004_udp/expected.json",
        # Several paths share a next hop and interface across levels and sources.
        "iosxe/show_isis_rib/001_local_lfa/expected.json",
        "iosxe/show_isis_rib/002_explicit_path/expected.json",
        "iosxe/show_isis_rib/003_alternates/expected.json",
        "iosxe/show_isis_rib/004_srapp/expected.json",
        "iosxe/show_isis_rib/005_invalid_sid/expected.json",
        "iosxe/show_isis_rib_15.0.0.15/001_policy/expected.json",
        "iosxe/show_isis_rib_3.3.3.3_255.255.255.0/001_multipath/expected.json",
        "iosxe/show_isis_rib_flex-algo/001_processes/expected.json",
        "iosxe/show_isis_rib_flex-algo_128_6.6.6.6_255.255.255.255/001_interarea/expected.json",
        # Parallel links and split prefix advertisements have no unique ID.
        "iosxe/show_isis_database_verbose/001_narrow/expected.json",
        "iosxe/show_isis_database_verbose/002_fragments/expected.json",
        "iosxe/show_isis_database_verbose/003_applications/expected.json",
        "iosxe/show_isis_database_verbose/004_loss/expected.json",
        "iosxe/show_isis_database_verbose/005_srv6/expected.json",
        # An mDNS record can have blank data or repeat across VLANs.
        "iosxe/show_mdns-sd_cache/001_ptr/expected.json",
        # Log events can repeat and their order matters.
        "iosxe/show_logging_onboard_rp_active_message_continuous/001_transceivers/expected.json",
        "iosxe/show_logging_onboard_switch_1_clilog/001_repeated/expected.json",
        "iosxe/show_isis_lsp-log/001_tagged/expected.json",
        "iosxe/show_isis_lsp-log/002_untagged/expected.json",
        # Meraki changes are ordered history. Several changes can share a timestamp.
        "iosxe/show_meraki_config_monitor/001_history/expected.json",
        # IPv6 paths can repeat a next hop or only report a forwarding ID.
        "iosxe/show_isis_ipv6_rib/001_unmarked/expected.json",
        "iosxe/show_isis_ipv6_rib/002_multipath/expected.json",
        "iosxe/show_isis_ipv6_rib/003_behaviors/expected.json",
        "iosxe/show_isis_ipv6_rib_flex-algo_132_FCCC-F132-C1--_48/001_flex/expected.json",
        # Switchovers can recur and the history preserves their printed order.
        "iosxe/show_redundancy_switchover_history/001_history/expected.json",
        # Transition order matters. Events and even event/state pairs repeat.
        "iosxe/show_pm_vp_interface_Gi3_0_3_1001/001_forwarding/expected.json",
        "iosxe/show_pm_port_interface_Gi1_0_24/001_access/expected.json",
        # The installed server list repeats an identical address, port, and A-ID.
        "iosxe/show_cts_environment-data/001_installed_list/expected.json",
        # Diagnostic events can share timestamps and repeat in the log.
        "iosxe/show_diagnostic_events/001_card/expected.json",
        # POST history can repeat the same test and module without a timestamp.
        # Preserve the order of begin and end messages, including repeated failures.
        "iosxe/show_post/001_switches/expected.json",
        "iosxe/show_post/002_modules/expected.json",
        "iosxe/show_post/003_mixed/expected.json",
        "iosxe/show_post/004_chassis/expected.json",
        "iosxe/show_post_switch_2/001_loopback/expected.json",
        "iosxe/show_diagnostic_post/001_load/expected.json",
        "iosxe/show_diagnostic_post/002_switches/expected.json",
        # --- Arista EOS ---
        # paths is a list-of-dicts; no natural unique key for multiple BGP paths
        # (locally originated routes have no next_hop to key on).
        "arista_eos/show_ip_bgp/001_basic/expected.json",
        "arista_eos/show_ip_bgp/002_multipath/expected.json",
        # Different peers can report the same next hop and received path ID.
        "arista_eos/show_ip_bgp_detail/001_basic/expected.json",
        # ECMP hops can share an interface and connected hops lack a gateway.
        "arista_eos/show_ip_route/001_bgp_connected_mixed/expected.json",
        "arista_eos/show_ip_route/002_ecmp_ospf_gateway/expected.json",
        # --- IOS ---
        # Advertised paths for a prefix can share a next hop.
        "ios/show_dmvpn/001_spoke/expected.json",
        "ios/show_ip_bgp/001_multiple_paths/expected.json",
        "iosxe/show_ip_bgp_neighbors_advertised-routes/001_local_routes/expected.json",
        "ios/show_ip_bgp_neighbors_advertised-routes/010_iosv/expected.json",
        "ios/show_ip_bgp_neighbors_advertised-routes/002_same_next_hop/expected.json",
        # EIGRP paths include redistributed successors with no address or interface.
        "ios/show_ip_eigrp_topology/001_basic/expected.json",
        "ios/show_ip_eigrp_topology/002_multiple_as/expected.json",
        # IPv4 and IPv6 ECMP paths can share interfaces and lack next-hop addresses.
        "ios/show_ip_route/001_basic_routes/expected.json",
        "ios/show_ip_route/002_mixed_protocols/expected.json",
        "ios/show_ipv6_route/001_mixed_protocols/expected.json",
        # Source interfaces can recur across VRFs. Log messages can repeat in order.
        "ios/show_logging/001_basic/expected.json",
        "ios/show_logging/002_with_hosts/expected.json",
        "ios/show_logging/004_multiple_source_interfaces_with_vrfs/expected.json",
        "ios/show_logging/005_persistent_with_all_flags/expected.json",
        "ios/show_logging/006_console_alerts_esm_dropped/expected.json",
        "ios/show_logging/007_sequence_numbered_logs_with_timezone/expected.json",
        "ios/show_logging/008_console_enabled_buffer_informational/expected.json",
        # PID 0 accounting names may repeat. Preserve the printed sort order.
        "ios/show_processes_memory/001_basic/expected.json",
        "ios/show_processes_memory_sorted/001_basic/expected.json",
        "ios/show_processes_memory_sorted/002_single_pool/expected.json",
        # --- IOS-XE ---
        # A session can print SGT, DGT, and NAT handles before and after
        # timer details. The records have no identifier and can be identical.
        "iosxe/show_platform_hardware_qfp_active_feature_firewall_ucode_scb_"
        "a_a_a_a_a_a_a_detail/001_sessions/expected.json",
        # BGP best-path indices refer to path order and next hops can repeat.
        "iosxe/show_bgp_l2vpn_evpn_evi_99_route-type_3/001_imported/expected.json",
        "iosxe/show_bgp_l2vpn_evpn_evi_201_route-type_3/001_community/expected.json",
        # VC state transitions are ordered and events can recur.
        "iosxe/show_l2vpn_evpn_vpws_vc_id_100_detail/001_history/expected.json",
        # Inspection events have no sequence number and can share a timestamp.
        "iosxe/show_ip_arp_inspection_log/001_events/expected.json",
        # Service path next hops are ordered, can share a remote system, and
        # have no common identifier across remote, IPsec, and blackhole paths.
        "iosxe/show_sdwan_policy_service-path_vpn_1_interface_GigabitEthernet1_0_1_source-ip_10.0.0.1_dest-ip_10.0.0.2_protocol_6/001_ipsec/expected.json",
        "iosxe/show_sdwan_policy_service-path_vpn_1_interface_GigabitEthernet1_0_1_source-ip_10.0.0.1_dest-ip_10.0.0.2_protocol_6_all/001_mixed_addresses/expected.json",
        "iosxe/show_sdwan_policy_service-path_vpn_1_interface_GigabitEthernet1_0_1_source-ip_10.0.0.1_dest-ip_10.0.0.2_protocol_6/002_remote/expected.json",
        "iosxe/show_sdwan_policy_service-path_vpn_1_interface_GigabitEthernet1_0_1_source-ip_10.0.0.1_dest-ip_10.0.0.2_protocol_6_all/002_interfaces/expected.json",
        "iosxe/show_sdwan_policy_service-path_vpn_1_interface_GigabitEthernet1_0_1_source-ip_10.0.0.1_dest-ip_10.0.0.2_protocol_6/003_blackhole/expected.json",
        # Two VRF blocks have only "???" in place of their names.
        "iosxe/show_crypto_mib_ipsec_flowmib_global/001_unnamed_vrfs/expected.json",
        # Packet and service statistics repeat "NO NAME" without identifiers.
        "iosxe/show_crypto_ikev2_performance/001_queue/expected.json",
        "iosxe/show_crypto_isakmp_performance/001_queue/expected.json",
        # Forwarding paths can share an interface and lack a next hop.
        "iosxe/show_mpls_forwarding-table_detail/001_repeated_header/expected.json",
        "iosxe/show_mpls_forwarding-table_labels_40_detail/001_tunnel/expected.json",
        "iosxe/show_mpls_forwarding-table_vrf_L3VPN-0051_detail/001_vpn/expected.json",
        # A RIP prefix can have identical next-hop rows.
        "iosxe/show_ip_rip_database/001_summaries/expected.json",
        "iosxe/show_ip_rip_database_vrf_VRF1/001_vrf/expected.json",
        # Static paths can omit either the gateway or the interface.
        "iosxe/show_ip_static_route/001_distances/expected.json",
        "iosxe/show_ip_static_route_vrf_VRF1/001_alternatives/expected.json",
        # IPv6 static paths can omit an interface or repeat a next hop.
        "iosxe/show_ipv6_static_detail/001_resolution/expected.json",
        "iosxe/show_ipv6_static_vrf_VRF1_detail/001_discard/expected.json",
        # Connected paths lack gateways, and routing descriptors can share one.
        "iosxe/show_ip_route_vrf_vrf-a_bgp/001_recursive/expected.json",
        "iosxe/show_ip_route_vrf_vrf-a_connected/001_replicated/expected.json",
        "iosxe/show_ip_route_vrf_foo_static/001_replicated/expected.json",
        "iosxe/show_ip_route_vrf_v2_static/001_leaked/expected.json",
        "iosxe/show_ip_route_multicast/001_subnets/expected.json",
        "iosxe/show_ip_route_multicast_static/001_recursive/expected.json",
        "iosxe/show_ip_route_multicast_vrf_foo_topology_test/001_replicated/expected.json",
        "iosxe/show_ip_route_multicast_vrf_foo_topology_test_10.0.0.0/001_lookup/expected.json",
        # Probe samples are ordered and multiple packets can share a timestamp.
        "iosxe/show_performance-measurement_sr-policy_detail_private_verbose/001_atomic_paths/expected.json",
        # Several owners can share one preference. Older outputs omit the owner.
        "iosxe/show_segment-routing_traffic-eng_policy_all/002_down/expected.json",
        "iosxe/show_segment-routing_traffic-eng_policy_name_SRTE_POL_1/002_inactive/expected.json",
        # SR-TE label stacks can repeat labels in order. Policy event histories
        # can also contain multiple events with the same timestamp.
        "iosxe/show_segment-routing_traffic-eng_policy_all/001_preferences/expected.json",
        "iosxe/show_segment-routing_traffic-eng_policy_all/003_affinity/expected.json",
        "iosxe/show_segment-routing_traffic-eng_policy_all_detail/001_history/expected.json",
        "iosxe/show_segment-routing_traffic-eng_policy_name_SRTE_POL_1/001_dynamic/expected.json",
        "iosxe/show_segment-routing_traffic-eng_policy_name_r5-15-s_detail/001_down/expected.json",
        "iosxe/show_segment-routing_traffic-eng_policy_name_r5-15-s_detail/002_relative/expected.json",
        "iosxe/show_segment-routing_traffic-eng_policy_name_testing123456789_987654321_123456789_987654321/001_segment_lists/expected.json",
        # Classic CEF via paths can lack an address or share a next hop.
        "ios/show_ip_cef_detail/001_switching/expected.json",
        "ios/show_ip_cef_detail/002_netflow/expected.json",
        "ios/show_ip_cef_detail/003_switchover/expected.json",
        # CEF paths can share a next hop and actions can lack an address.
        "iosxe/show_ip_cef_10.16.2.2_detail/001_repairs/expected.json",
        "iosxe/show_ip_cef_22.1.0.0_16_detail/001_recursive/expected.json",
        "iosxe/show_ip_cef_detail/001_distributed/expected.json",
        "iosxe/show_ip_cef_vrf_blue_0.0.0.0_0_detail/001_unresolved/expected.json",
        "iosxe/show_ip_cef_vrf_red_0.0.0.0_0_detail/001_lisp/expected.json",
        "iosxe/show_ip_cef_vrf_red_128.0.0.0_2_detail/001_encap/expected.json",
        "iosxe/show_ipv6_cef/001_multipath/expected.json",
        # Output chains interleave repeated labels and adjacencies in order.
        "iosxe/show_ip_cef_10.100.5.5_internal/001_repair/expected.json",
        "iosxe/show_ip_cef_10.19.198.239_internal/001_midchain/expected.json",
        "iosxe/show_ip_cef_internal/001_vrf_table/expected.json",
        "iosxe/show_ip_cef_vrf_MG501_10.55.50.1_internal/001_binding_sid/expected.json",
        "iosxe/show_ip_cef_vrf_MG501_192.168.1.1_internal/001_label_stack/expected.json",
        # BGP path order matters and multiple paths can share a next hop.
        "iosxe/show_bgp_all_detail/003_link_local/expected.json",
        "iosxe/show_bgp_vrf_VRF1_10.4.1.1/001_cost/expected.json",
        "iosxe/show_bgp_vpnv4_unicast_vrf_green_1-1-192.1.0.40-24/001_vxlan/expected.json",
        "iosxe/show_ip_bgp_vpnv4_all_neighbors_10.82.15.252_received-routes/001_compact/expected.json",
        "iosxe/show_ip_bgp_l2vpn_vpls_all/001_ve_blocks/expected.json",
        "iosxe/show_ip_bgp_l2vpn_evpn_all/001_multipath/expected.json",
        "iosxe/show_ip_bgp_vpnv4_rd_65109-10000/001_internal/expected.json",
        "iosxe/show_ip_bgp_vpnv4_vrf_blue_10.144.0.0/001_additional/expected.json",
        "iosxe/show_ip_bgp_vpnv4_rd_65000-100_neighbors_172.16.1.1_advertised-routes/001_local/expected.json",
        # Advertised paths for a prefix can share a next hop.
        "iosxe/show_ip_bgp_ipv4_unicast_neighbors_10.169.197.252_advertised-routes/001_wrapped/expected.json",
        "iosxe/show_ip_bgp_neighbors_10.169.197.252_advertised-routes/001_additional/expected.json",
        # Advertised paths for a prefix can share a next hop.
        "iosxe/show_ip_bgp_neighbors_10.20.0.1_advertised-routes/001_mixed/expected.json",
        "iosxe/show_ip_bgp_vpnv4_vrf_TEST-VPN_neighbors_10.169.197.252_advertised-routes/001_vrf/expected.json",
        # BGP paths can share both an RD and a next hop. No path ID is printed.
        "iosxe/show_bgp_ipv6_unicast/004_wrapped/expected.json",
        "iosxe/show_bgp_l2vpn_evpn_evi_101/001_evpn/expected.json",
        "iosxe/show_bgp_all_neighbors_10.186.0.2_advertised-routes/001_vpn/expected.json",
        "iosxe/show_bgp_all_neighbors_10.106.102.3_advertised-routes/001_link_state/expected.json",
        "iosxe/show_bgp_all_neighbors_10.4.6.6_advertised-routes/001_families/expected.json",
        "iosxe/show_bgp_vpnv4_unicast_all_neighbors_192.168.36.119_advertised-routes/001_multiple_vrfs/expected.json",
        "iosxe/show_bgp_neighbors_10.121.1.2_advertised-routes/001_wrapped/expected.json",
        "iosxe/show_bgp_vpnv4_unicast_vrf_tel-189_neighbors_10.193.16.177_received-routes/001_vrf/expected.json",
        # Multiple BGP paths for a prefix can share a next hop.
        "iosxe/show_bgp_all_neighbors_10.186.0.2_routes/001_vpn/expected.json",
        "iosxe/show_bgp_all_neighbors_10.4.6.6_received-routes/001_vpn/expected.json",
        "iosxe/show_bgp_all_neighbors_10.4.6.6_routes/001_external/expected.json",
        "iosxe/show_bgp_all_neighbors_2001-2-2-2--2_routes/001_ipv6/expected.json",
        "iosxe/show_bgp_l2vpn_vpls_rd_5918-3051_detail/001_vpls/expected.json",
        "iosxe/show_bgp_vpnv4_unicast_all_neighbors_192.168.36.119_routes/001_scoped/expected.json",
        "iosxe/show_ip_bgp_l2vpn_evpn_detail/001_ipv6_vtep/expected.json",
        "iosxe/show_ip_bgp_l2vpn_evpn_evi_11_detail/001_multipath/expected.json",
        "iosxe/show_ip_bgp_l2vpn_evpn_evi_5_route-type_6/001_multicast/expected.json",
        "iosxe/show_ip_bgp_l2vpn_evpn_route-type_1_03AABB00000002000001_0/001_labels/expected.json",
        "iosxe/show_ip_bgp_l2vpn_evpn_route-type_2_0_022651BDC820_192.168.19.2/001_rr_client/expected.json",
        "iosxe/show_ip_bgp_l2vpn_evpn_route-type_5/001_prefixes/expected.json",
        "iosxe/show_ip_bgp_l2vpn_evpn_route-type_6/001_igmp/expected.json",
        "iosxe/show_ip_bgp_vpnv4_rd_3-3_11.11.11.11/001_binding_sid/expected.json",
        "iosxe/show_ip_bgp_vpnv4_rd_65109-4093_10.229.11.11/001_reflected/expected.json",
        "iosxe/show_ip_bgp_vpnv4_vrf_VRF1_detail/001_cost/expected.json",
        "iosxe/show_bgp_all/001_basic/expected.json",
        "iosxe/show_bgp_all/001_live_device/expected.json",
        "iosxe/show_bgp_all/002_multiple_rds_and_vrfs/expected.json",
        "iosxe/show_bgp_all/003_ipv6_local_and_mapped_next_hops/expected.json",
        "iosxe/show_bgp_all_detail/001_basic/expected.json",
        "iosxe/show_bgp_all_detail/001_live_device/expected.json",
        "iosxe/show_bgp_all_detail/002_vpn_with_communities/expected.json",
        # DNS resolver preference order spans both scoped and unscoped addresses.
        "iosxe/show_ip_dns_view/001_vrf/expected.json",
        # Connection history preserves completion order and can repeat endpoints.
        "iosxe/show_ip_http_server_all/001_compact/expected.json",
        "iosxe/show_ip_http_server_all/002_aligned/expected.json",
        # A prefix can have multiple BGP paths through the same next hop.
        "iosxe/show_ip_bgp_all_neighbors_10.1.1.1_routes/001_families/expected.json",
        "iosxe/show_ip_bgp_ipv4_mdt_vrf_vpn144/001_mdt/expected.json",
        # RSVP explicit routes are ordered and can revisit an address.
        "iosxe/show_ip_rsvp_sender_detail_filter_dst-port_30/001_backup/expected.json",
        # Bindings can repeat the same VLAN, address, MAC and port. Age is
        # a reading, so retain all observations in their printed order.
        "iosxe/show_device-tracking_database/001_mixed_timers/expected.json",
        "iosxe/show_device-tracking_database/002_ipv6_prefixes/expected.json",
        "iosxe/show_device-tracking_database/003_repeated_addresses/expected.json",
        "iosxe/show_device-tracking_database/004_vlan_summary/expected.json",
        "iosxe/show_device-tracking_database/005_dhcp_lease/expected.json",
        "iosxe/show_device-tracking_database_interface_Gi2_0_46_details/001_dhcp/expected.json",
        "iosxe/show_device-tracking_database_vlan_70_details/001_mixed/expected.json",
        # MAC-filtered bindings retain observations that can share an IP.
        "iosxe/show_device-tracking_database_mac_d4e8.801f.4875/001_multiple_vlans/expected.json",
        "iosxe/show_device-tracking_database_mac_dead.beef.0001/001_static/expected.json",
        "iosxe/show_device-tracking_database_mac_b811.4b0e.2630_details/001_transactions/expected.json",
        # History order matters and several events and messages share a timestamp.
        "iosxe/show_device-tracking_events/001_transitions/expected.json",
        "iosxe/show_device-tracking_messages/001_mixed/expected.json",
        # Detailed events may share a timestamp, interface and message type.
        "iosxe/show_device-tracking_messages_detailed_4/001_dhcpv6/expected.json",
        # A server can repeat with the same VLAN, MAC, address, DUID and port.
        "iosxe/show_dhcp-server-tracking_database/001_servers/expected.json",
        "iosxe/show_dhcp-server-tracking_database_detail/001_replies/expected.json",
        # A tunnel address can repeat with only its attribute differing.
        "iosxe/show_dmvpn/001_basic/expected.json",
        "iosxe/show_dmvpn/002_multiple_interfaces/expected.json",
        "iosxe/show_dmvpn/003_hub_with_ipv6_nbma/expected.json",
        "iosxe/show_dmvpn/004_dual_stack_hub/expected.json",
        "iosxe/show_dmvpn/005_dual_stack_spoke/expected.json",
        # BGP paths can share next hops, even within one address family and RD.
        "iosxe/show_ip_bgp/001_basic/expected.json",
        "iosxe/show_ip_bgp/002_multipath_and_continuations/expected.json",
        "iosxe/show_ip_bgp/003_wrapped_networks/expected.json",
        "iosxe/show_bgp_ipv6_unicast/001_two_routers/expected.json",
        "iosxe/show_bgp_ipv6_unicast/002_long_next_hops/expected.json",
        "iosxe/show_ip_bgp_all/001_live_device/expected.json",
        "iosxe/show_ip_bgp_all/001_vpnv4_with_wrapped_prefix/expected.json",
        "iosxe/show_ip_bgp_all/002_multiple_address_families/expected.json",
        "iosxe/show_ip_bgp_all_detail/001_live_device/expected.json",
        "iosxe/show_ip_bgp_all_detail/001_vpnv4_multiple_rds/expected.json",
        "iosxe/show_ip_bgp_all_detail/002_multiple_vrfs_with_no_best_path/expected.json",
        "iosxe/show_ip_bgp_regexp_^$/001_basic/expected.json",
        # Parent and peer timers repeat with only a changing expiration reading.
        "iosxe/show_ip_eigrp_timers/001_basic/expected.json",
        "iosxe/show_ip_eigrp_timers/002_single_hello_peer/expected.json",
        # Connected routing descriptors have no next-hop IP to key on.
        "iosxe/show_ip_route_0.0.0.0_0/001_bgp/expected.json",
        "iosxe/show_ip_route_0.0.0.0_0/002_redistribution/expected.json",
        "iosxe/show_ip_route_10.13.115.1/001_connected/expected.json",
        "iosxe/show_ip_route_10.16.2.2/001_ospf/expected.json",
        "iosxe/show_ip_route_192.168.234.0/001_eigrp/expected.json",
        "iosxe/show_ip_route_192.168.4.10/001_route_map/expected.json",
        "iosxe/show_ip_route_vrf_Mgmt-intf_0.0.0.0/001_static/expected.json",
        # ECMP paths can share interfaces and connected routes lack next-hop IPs.
        "iosxe/show_ip_route/001_live_device/expected.json",
        "iosxe/show_ip_route/001_vrf_routes/expected.json",
        "iosxe/show_ip_route/002_multi_protocol_ecmp/expected.json",
        "iosxe/show_ip_route/003_vrf1_eigrp_ospf_isis_rip/expected.json",
        "iosxe/show_ip_route/004_route_flags/expected.json",
        "iosxe/show_ip_route/005_mixed_protocols_summary_null0/expected.json",
        "iosxe/show_ip_route/006_simple_connected_with_timestamp/expected.json",
        # next_hops is a list-of-dicts; no natural unique key for ECMP entries.
        "iosxe/show_ip_route_ospf/001_basic/expected.json",
        # IPv6 paths can share an interface or omit a next-hop address.
        "iosxe/show_ipv6_route/001_default_vrf_ecmp/expected.json",
        "iosxe/show_ipv6_route/002_vrf_with_tags/expected.json",
        "iosxe/show_ipv6_route/003_vrf1_isis_rip/expected.json",
        "iosxe/show_ipv6_route/004_static_nexthop_only/expected.json",
        "iosxe/show_ipv6_route_bgp/001_two_routers/expected.json",
        "iosxe/show_ipv6_route_vrf_Red/001_genie/expected.json",
        "iosxe/show_ipv6_route_ospf/001_two_routers/expected.json",
        # Connected paths lack next-hop addresses and indirect paths lack ports.
        "iosxe/show_ipv6_route_multicast/001_static/expected.json",
        "iosxe/show_ipv6_route_updated/001_multipath/expected.json",
        "iosxe/show_ipv6_route_vrf_VRF1_updated/001_ospf/expected.json",
        # paths is a list-of-dicts; a local label can print identical path rows
        # (same outgoing label/interface/next hop), so no natural unique key.
        "iosxe/show_mpls_forwarding-table/001_te_tunnels_sr_merged/expected.json",
        "iosxe/show_mpls_forwarding-table/002_wide_prefix_column/expected.json",
        "iosxe/show_mpls_forwarding-table/003_flex_algo_wrapped_drop/expected.json",
        "iosxe/show_mpls_forwarding-table_prefix/001_no_local_label/expected.json",
        "iosxe/show_mpls_forwarding-table_prefix_algo/001_flex_algo/expected.json",
        "iosxe/show_mpls_forwarding-table_vrf/001_mvpn_wrapped/expected.json",
        # Source interfaces can recur across VRFs. Log messages can repeat in order.
        "iosxe/show_logging/001_basic/expected.json",
        "iosxe/show_logging/001_live_device/expected.json",
        "iosxe/show_logging/002_console_enabled_persistent_enabled/expected.json",
        "iosxe/show_logging/003_multiple_source_interfaces_with_vrfs/expected.json",
        "iosxe/show_logging/005_many_log_messages_wireless/expected.json",
        "iosxe/show_logging/006_ipv6_trap_hosts_monitor_informational/expected.json",
        # events uses list-of-dicts; no natural unique key for event log entries
        # (same event_type can repeat at the same timestamp).
        "iosxe/show_license_eventlog/001_basic/expected.json",
        "iosxe/show_license_eventlog_2/001_endpoint_usage/expected.json",
        # RADIUS AVPs can repeat even with the same type, vendor, and subtype.
        "iosxe/show_monitor_capture_test_buffer_display-filter_radius_detailed/001_radius/expected.json",
        # PID 0 accounting names may repeat. Preserve the printed sort order.
        "iosxe/show_processes_memory/001_basic/expected.json",
        "iosxe/show_processes_memory/001_live_device/expected.json",
        "iosxe/show_processes_memory/003_sorted_two_pools_with_total_line/expected.json",
        "iosxe/show_processes_memory_sorted/001_live_device/expected.json",
        # entries uses list-of-dicts; no natural unique key for redundancy history
        # events (timestamps repeat heavily).
        "iosxe/show_redundancy_history_reverse/001_basic/expected.json",
        # SD-WAN histories have no event IDs. Timestamps can repeat and CLI
        # ordering matters, including repeated transitions on the same peer.
        "iosxe/show_sdwan_bfd_history/001_events/expected.json",
        "iosxe/show_sdwan_control_connection-history/001_errors/expected.json",
        "iosxe/show_sdwan_reboot_history/001_events/expected.json",
        # Route replication rules can repeat a protocol and omit the source VRF,
        # topology, and process. No printed identifier uniquely names each rule.
        "iosxe/show_topology/002_details/expected.json",
        "iosxe/show_topology_detail_all/001_private_vrf/expected.json",
        "iosxe/show_topology_detail_ipv4_multicast_topo_base/001_multicast/expected.json",
        "iosxe/show_topology_detail_ipv6_all/001_missing_source/expected.json",
        "iosxe/show_topology_detail_vrf_default_ipv4_topo_t1/001_replication/expected.json",
        "iosxe/show_topology_detail_vrf_v1_all/001_families/expected.json",
        "iosxe/show_topology_detail_vrf_v2_ipv4_multicast_all/001_multiple/expected.json",
        # Parallel IS links can repeat a neighbor. Reachability TLVs can repeat
        # prefixes without a path ID, and locator TLVs can split one prefix
        # and algorithm across multiple advertisements. End SID sub-TLVs have
        # no guaranteed unique occurrence within a locator.
        "iosxe/show_isis_database_detail/001_basic/expected.json",
        "iosxe/show_isis_database_detail/002_interarea_external/expected.json",
        # --- Cisco ASA ---
        # IP, interface and MAC can all repeat with different ages or flags.
        "cisco_asa/show_arp/001_basic/expected.json",
        # Paths have no common unique ID, and connected paths lack a gateway.
        "cisco_asa/show_route/001_multipath/expected.json",
        "cisco_asa/show_route/002_vpn/expected.json",
        "cisco_asa/show_route/003_external/expected.json",
        "cisco_asa/show_route/004_tunneled/expected.json",
        # Messages can repeat with identical timestamps or no timestamp.
        "cisco_asa/show_logging/001_timestamps/expected.json",
        "cisco_asa/show_logging/002_hostname/expected.json",
        "cisco_asa/show_logging/003_servers/expected.json",
        "cisco_asa/show_logging/004_identifier/expected.json",
        # Translations can share both endpoints and have no identifier.
        "cisco_asa/show_xlate/001_wrapped/expected.json",
        # --- Cisco FTD ---
        # BGP paths can share a next hop. No peer or path ID is printed.
        "cisco_ftd/show_route_bgp/001_basic/expected.json",
        # --- Cisco IOS-XR ---
        # PLIM and OTN numbers repeat across cards without a printed slot.
        "cisco_iosxr/show_controllers_hundredgige_all/001_cpak/expected.json",
        # Events can repeat at the same timestamp. Preserve their printed order.
        "cisco_iosxr/show_evpn_ethernet-segment_private/001_gates/expected.json",
        "cisco_iosxr/show_evpn_ethernet-segment_private/002_multihoming/expected.json",
        "cisco_iosxr/show_evpn_ethernet-segment_private/003_filters/expected.json",
        # MAC events repeat at the same timestamp, including identical flags and names.
        "cisco_iosxr/show_evpn_evi_mac_private/002_legacy_history/expected.json",
        "cisco_iosxr/show_evpn_evi_mac_private/003_multiple_bindings/expected.json",
        "cisco_iosxr/show_evpn_evi_mac_private/004_srv6_history/expected.json",
        # BGP paths can share a network and next hop within one RD, as in
        # the EVPN capture. These tables do not print a unique path ID.
        # Local SID paths have no identifier and can share a SID.
        "cisco_iosxr/show_bgp_vrf_SRV6_L3VPN_BE_ipv6_unicast_local-sids/001_wrapped/expected.json",
        "cisco_iosxr/show_bgp_vrf_SRV6_L3VPN_BE_ipv4_unicast_local-sids/001_ipv4/expected.json",
        "cisco_iosxr/show_bgp_vrf/001_basic/expected.json",
        # BGP paths can share both prefix and next hop. Trigger histories
        # have repeated timestamps and thread IDs and preserve event order.
        "cisco_iosxr/show_bgp_ipv4_unicast_111.111.111.111_32_brief/001_two_paths/expected.json",
        "cisco_iosxr/show_bgp_instance_all_vrf_UIE-INET-EDGE_ipv4_unicast_neighbors_10.156.17.25_received_routes/001_received/expected.json",
        "cisco_iosxr/show_bgp_ipv4_unicast/001_multipath/expected.json",
        "cisco_iosxr/show_bgp_instance_default_all_all/001_dual_stack/expected.json",
        "cisco_iosxr/show_bgp_instance_default_all_all_process_detail/001_speaker/expected.json",
        "cisco_iosxr/show_bgp/001_next_hop/expected.json",
        "cisco_iosxr/show_bgp_l2vpn_evpn/001_basic/expected.json",
        "cisco_iosxr/show_bgp_instance_all_vrf_default_ipv4_unicast/001_no_rd/expected.json",
        "cisco_iosxr/show_bgp_instance_all_vrf_default_vpnv4_unicast/001_xrv9k/expected.json",
        "cisco_iosxr/show_bgp_l2vpn_vpls/001_xrd/expected.json",
        "cisco_iosxr/show_bgp_vpnv4_unicast/001_xrv9k/expected.json",
        "cisco_iosxr/show_bgp_vpnv4_unicast_vrf/001_rd_excerpt/expected.json",
        "cisco_iosxr/show_bgp_vpnv6_unicast/001_xrv9k/expected.json",
        "cisco_iosxr/show_bgp_vpnv6_unicast/002_xrv9k/expected.json",
        "cisco_iosxr/show_bgp_vrf_ipv4_unicast/001_xrd/expected.json",
        # Connected routes omit the gateway and ECMP paths can share an interface.
        "cisco_iosxr/show_ip_route/001_ospf_ecmp_connected/expected.json",
        "cisco_iosxr/show_ip_route/002_mixed_protocols_ecmp/expected.json",
        # One active node can have several process group rows, and no field in
        # a row is unique.
        "cisco_iosxr/show_redundancy_summary/001_basic/expected.json",
        "cisco_iosxr/show_redundancy_summary/003_no_role_letters_not_configured/expected.json",
        "cisco_iosxr/show_redundancy_summary/005_ready_without_roles/expected.json",
        "cisco_iosxr/show_redundancy_summary/006_bare_na/expected.json",
        "cisco_iosxr/show_redundancy_summary/007_no_standby/expected.json",
        "cisco_iosxr/show_redundancy_summary/008_two_proc_group_rows/expected.json",
        # Syslog timestamps repeat and message order matters.
        "cisco_iosxr/show_logging/001_basic/expected.json",
        # ECMP paths are ordered and each carries its own repair information.
        "cisco_iosxr/show_isis_fast-reroute/001_ecmp/expected.json",
        "cisco_iosxr/show_isis_fast-reroute_detail/001_ecmp/expected.json",
        "cisco_iosxr/show_isis_fast-reroute_detail/002_lfa/expected.json",
        # Events can share a timestamp; printed latest first.
        "cisco_iosxr/show_pce_lsp_detail/002_event_history/expected.json",
        # event_trace_history uses list-of-dicts; no natural unique key for event
        # trace entries (same event can repeat at the same timestamp).
        "cisco_iosxr/show_l2vpn_forwarding_message_counters/001_basic/expected.json",
        "cisco_iosxr/show_l2vpn_forwarding_message_counters/002_single_line/expected.json",
        # state_change_history uses list-of-dicts; no natural unique key for HSRP
        # state transitions (several can share one timestamp).
        "cisco_iosxr/show_hsrp_detail/001_ipv4_ipv6_coup_resign/expected.json",
        "cisco_iosxr/show_hsrp_detail/002_version2_next_hello/expected.json",
        "cisco_iosxr/show_hsrp_detail/003_standby_remote_active_priority/expected.json",
        "cisco_iosxr/show_hsrp_detail/004_label_slave_group/expected.json",
        # IS-IS can use several gateways on one LAN or the same next-hop
        # address on parallel unnumbered links. No path ID is printed.
        "cisco_iosxr/show_route_ipv4_isis/001_basic/expected.json",
        # Filtered paths can repeat an address on different links or in different VRFs.
        "cisco_iosxr/show_route_vrf_all_ipv4_bgp/001_xrd/expected.json",
        "cisco_iosxr/show_route_vrf_ipv4_static/001_xrd/expected.json",
        "cisco_iosxr/show_route_vrf_ipv4_static/002_xrd/expected.json",
        # Connected hops omit the gateway and recursive hops can omit the
        # interface. Detail paths can include backup descriptors and lack
        # a consistent ID, even when some blocks print an NHID.
        "cisco_iosxr/show_route_vrf_VRF1_ipv4_local/001_connected/expected.json",
        "cisco_iosxr/show_route_ipv4/001_mixed_protocols_ecmp/expected.json",
        "cisco_iosxr/show_route_ipv4/002_isis_frr_backup/expected.json",
        "cisco_iosxr/show_route_ipv4/003_ospf_external_candidate_default/expected.json",
        "cisco_iosxr/show_route_ipv4/004_single_route_no_legend/expected.json",
        "cisco_iosxr/show_route_ipv4/005_truncated_capture_bgp/expected.json",
        "cisco_iosxr/show_route_ipv4/006_static_null0_gateway_set/expected.json",
        "cisco_iosxr/show_route_vrf_all_ipv4/001_multi_vrf_empty_vrf/expected.json",
        "cisco_iosxr/show_route_vrf_VRF1_ipv4/001_nexthop_in_default_vrf/expected.json",
        "cisco_iosxr/show_route_ipv4_next-hop_MgmtEth0_RP0_CPU0_0/001_genie/expected.json",
        "cisco_iosxr/show_route_ipv4_prefix_connected/001_redist_advertisers/expected.json",
        "cisco_iosxr/show_route_ipv4_prefix_default/001_isis_candidate_default/expected.json",
        "cisco_iosxr/show_route_ipv4_prefix_detail/001_bgp_srv6_detail/expected.json",
        "cisco_iosxr/show_route_ipv4_prefix_isis_frr/001_protected_backup_paths/expected.json",
        "cisco_iosxr/show_route_vrf_ipv4_prefix_bgp_external/001_unindented_detail/expected.json",
        "cisco_iosxr/show_route_vrf_ipv4_prefix_default/001_bgp_nexthop_vrf/expected.json",
        "cisco_iosxr/show_route_ipv6/001_wrapped_ecmp_nexthop_vrf/expected.json",
        "cisco_iosxr/show_route_ipv6/002_ipv4_mapped_prompt_log/expected.json",
        "cisco_iosxr/show_route_ipv6/003_unindented_continuations_gateway/expected.json",
        "cisco_iosxr/show_route_ipv6/004_isis_candidate_default/expected.json",
        "cisco_iosxr/show_route_ipv6_local-srv6/001_srv6_endpoints/expected.json",
        "cisco_iosxr/show_route_ipv6_prefix_detail/001_bgp_srv6_detail/expected.json",
        "cisco_iosxr/show_route_ipv6_prefix_isis_frr/001_protected_ti_lfa_backup/expected.json",
        "cisco_iosxr/show_route_vrf_ipv6_prefix/001_bgp_ipv4_mapped_nexthop/expected.json",
        # --- Cisco FTD ---
        # BGP hops can share a gateway and FTD can omit the interface.
        "cisco_ftd/show_route/001_basic/expected.json",
        # --- NX-OS ---
        # Process names repeat, even among rows with no PID. Keep their order.
        "nxos/show_processes/001_basic/expected.json",
        "nxos/show_processes/002_not_running_process/expected.json",
        "nxos/show_processes/003_repeated_names/expected.json",
        # Multiple MFIB operations can share a route and timestamp. Preserve order.
        "nxos/show_forwarding_internal_trace_mfib_v4-route-history/"
        "001_operations/expected.json",
        # HSRP history is ordered. The bracketed number is a display position.
        "nxos/show_hsrp_internal_event-history_errors/001_errors/expected.json",
        "nxos/show_hsrp_internal_event-history_debugs/001_debugs/expected.json",
        "nxos/show_hsrp_internal_event-history_msgs/001_payloads/expected.json",
        # NX-Secure event timestamps repeat and SNo only numbers the rows.
        "nxos/show_nxsecure_log_lp00003/001_events/expected.json",
        # Install steps can share a timestamp and must retain execution order.
        "nxos/show_install_all_status/001_upgrade/expected.json",
        "nxos/show_install_all_status/002_failure/expected.json",
        "nxos/show_install_all_status/003_compatibility/expected.json",
        # Configured next hops can repeat with and without an interface.
        "nxos/show_ip_static-route_multicast_vrf_all/001_mixed/expected.json",
        "nxos/show_ip_static-route/001_default/expected.json",
        "nxos/show_ip_static-route/002_recursive/expected.json",
        # Flap damping can track more than one path per prefix and peer
        # (RFC 2439 section 4.4.3). The final Link-State row also lacks a key.
        "nxos/show_bgp_all_dampening_flap-statistics/001_route_distinguishers/expected.json",
        "nxos/show_bgp_all_dampening_flap-statistics/002_best_paths/expected.json",
        # Both paths for 10.13.13.0/22 share the same next hop and source.
        "nxos/show_bgp_vrf_all_ipv4_unicast_detail/002_multiple_paths/expected.json",
        # BGP paths have no unique key, even when the next hop is printed.
        "nxos/show_bgp_ipv4_unicast_labels/001_multiple_paths/expected.json",
        "nxos/show_bgp_ipv4_unicast_labels_vrf_all/001_mixed/expected.json",
        "nxos/show_bgp_ipv6_unicast_labels_vrf_all/001_wrapped/expected.json",
        "nxos/show_bgp_vrf_VRF1_all_neighbors_10.4.6.6_advertised-routes/001_as_sets/expected.json",
        "nxos/show_bgp_vrf_all_all/003_multicast/expected.json",
        "nxos/show_bgp_vrf_all_all/004_imported_evpn/expected.json",
        "nxos/show_bgp_vrf_all_all_neighbors_10.106.101.1_routes/001_vpnv6/expected.json",
        "nxos/show_bgp_vrf_all_ipv4_unicast_neighbors_10.1.1.1_routes/001_missing_vrf/expected.json",
        "nxos/show_bgp_vrf_all_ipv4_unicast_neighbors_10.2.56.11_routes/001_multipath/expected.json",
        "nxos/show_bgp_vrf_default_all_neighbors_10.106.102.3_advertised-routes/001_link_state/expected.json",
        "nxos/show_bgp_vrf_default_all_neighbors_10.186.0.2_routes/001_vpn/expected.json",
        "nxos/show_bgp_vrf_default_ipv6_unicast/001_wrapped/expected.json",
        # Both BGP commands report paths that can share a next hop and AS path.
        "nxos/show_bgp_vrf_all_all/001_basic/expected.json",
        "nxos/show_bgp_vrf_all_all/002_evpn/expected.json",
        "nxos/show_ip_bgp/001_basic_routes/expected.json",
        "nxos/show_ip_bgp/002_multi_vrf/expected.json",
        "nxos/show_ip_bgp/003_route_distinguisher/expected.json",
        "nxos/show_ip_bgp/004_ipv6_wrapped_networks/expected.json",
        # A RIP next hop can repeat and redistributed paths lack an interface.
        "nxos/show_ip_rip_route/001_multiple_paths/expected.json",
        "nxos/show_ipv6_rip_route_vrf_all/001_multiple_paths/expected.json",
        # Consistency diagnostics repeat, even verbatim, within the same pass.
        "nxos/show_consistency-checker_service-acceleration_vrf_vxlan-1001/"
        "001_redirect/expected.json",
        "nxos/show_consistency-checker_service-acceleration_vlan_2001-2031/"
        "001_range/expected.json",
        # Attachment types repeat and some rows have neither name nor alias.
        "nxos/show_virtual-service_detail/001_activated/expected.json",
        "nxos/show_virtual-service_detail_name_lxc_8/001_installed/expected.json",
        # Local FabricPath paths have no interface or other next-hop identifier.
        "nxos/show_fabricpath_route/001_basic/expected.json",
        # IPv4 and IPv6 local and direct paths can have the same gateway and
        # interface. Recursive paths can omit the interface entirely.
        "nxos/show_routing_bgp/001_ipv6/expected.json",
        "nxos/show_routing_10.36.3.3/001_attached/expected.json",
        "nxos/show_routing_10.4.1.1/001_hidden/expected.json",
        "nxos/show_ip_route/001_ospf_single_vrf/expected.json",
        "nxos/show_ip_route/002_mixed_protocols_vxlan/expected.json",
        "nxos/show_ip_route/003_bgp_cross_vrf_special_names/expected.json",
        "nxos/show_ip_route/005_bgp_ecmp_vxlan_elb_allbest/expected.json",
        "nxos/show_ip_route/006_multi_vrf_route_not_found/expected.json",
        "nxos/show_ip_route/007_non_best_paths_time_suffix/expected.json",
        "nxos/show_ip_route/008_null0_static_hidden_bgp_bypass/expected.json",
        "nxos/show_ipv6_route/001_multi_vrf_mixed_protocols/expected.json",
        "nxos/show_ipv6_route/002_vxlan_overlay/expected.json",
        "nxos/show_ipv6_route/003_eigrp_subinterfaces/expected.json",
        # --- Cisco ACI (NX-OS parsers registered for ACI) ---
        # The shared IPv4 parser also handles overlay hops without an interface.
        # The gateway alone does not identify a path.
        "aci/show_ip_route/001_aci_pervasive_overlay_vrf/expected.json",
        # --- Juniper Junos ---
        # OSPF next hops can lack addresses and identical backup hops can recur.
        "juniper_junos/show_ospf3_route_2001_30___64/001_multipath/expected.json",
        "juniper_junos/show_ospf3_route_network_extensive/001_networks/expected.json",
        "juniper_junos/show_ospf_route_10.135.0.0_24/001_multipath/expected.json",
        "juniper_junos/show_ospf_route_brief/001_forwarding/expected.json",
        "juniper_junos/show_ospf_route_detail/001_attributes/expected.json",
        "juniper_junos/show_ospf_route_network_extensive/001_networks/expected.json",
        # Alarms can share a timestamp and class, and have no unique alarm ID.
        "juniper_junos/show_chassis_alarms/001_multiple/expected.json",
        # As in show version, packages can repeat. BFDD also prints twice
        # with identical build information in the detail capture.
        "juniper_junos/show_version_detail/001_builds/expected.json",
        "juniper_junos/show_version_invoke-on_all-routing-engines/001_re0/expected.json",
        # Log events can repeat within the same second.
        "juniper_junos/show_firewall_log/001_denied/expected.json",
        "juniper_junos/show_log_messages/001_syslog/expected.json",
        # Flow records lack IDs and can share endpoints and labels.
        "juniper_junos/show_services_accounting_aggregation_template_template-name_xflow2_extensive/"
        "001_ipv6/expected.json",
        "juniper_junos/show_services_accounting_aggregation_template_template-name_xflow2_extensive/"
        "002_mpls/expected.json",
        "juniper_junos/show_services_accounting_aggregation_template_template-name_xflow2_extensive/"
        "003_labels/expected.json",
        "juniper_junos/show_services_accounting_aggregation_template_template-name_xflow2_extensive/"
        "004_multiple/expected.json",
        # PF_KEY prints multiple unnamed blocks with identical headings.
        "juniper_junos/show_system_statistics/001_protocols/expected.json",
        # Probe order matters and timeouts have no identifier.
        "juniper_junos/traceroute_10.121.0.1_no-resolve/001_errors/expected.json",
        "juniper_junos/traceroute_10.135.0.2_no-resolve/001_hops/expected.json",
        # routes uses list-of-dicts because a prefix can have multiple routes
        # from the same protocol; next_hops has no natural unique key for ECMP.
        "juniper_junos/show_route_protocol_static_ipv6/001_wrapped/expected.json",
        "juniper_junos/show_route_protocol_ospf/001_multiple_tables/expected.json",
        "juniper_junos/show_route_protocol_static_10.169.14.240_32/001_multiple_tables/expected.json",
        "juniper_junos/show_route/001_basic/expected.json",
        # Junos BGP paths can repeat a protocol and next hop. MPLS operations
        # and ECMP hops are ordered, and local routes can lack a hop address.
        "juniper_junos/show_route_10.66.12.12_32_extensive/001_advertisement/expected.json",
        "juniper_junos/show_route_advertising-protocol_bgp_10.135.0.2_10.81.123.0_32/001_target/expected.json",
        "juniper_junos/show_route_advertising-protocol_bgp_10.145.0.3/001_self/expected.json",
        "juniper_junos/show_route_advertising-protocol_bgp_10.145.0.3_10.36.3.3_detail/001_external/expected.json",
        "juniper_junos/show_route_advertising-protocol_bgp_10.169.14.240_10.36.255.252_32_detail/001_label/expected.json",
        "juniper_junos/show_route_advertising-protocol_bgp_10.189.5.253/001_confed/expected.json",
        "juniper_junos/show_route_advertising-protocol_bgp_10.34.2.250_10.169.196.254_detail/001_confed/expected.json",
        "juniper_junos/show_route_advertising-protocol_bgp_2001_db8_7fc5_ca45__1/001_ipv6/expected.json",
        "juniper_junos/show_route_extensive/001_mixed/expected.json",
        "juniper_junos/show_route_extensive/002_reflector/expected.json",
        "juniper_junos/show_route_protocol_bgp_extensive_10.16.2.2/001_external/expected.json",
        "juniper_junos/show_route_protocol_ospf_extensive/001_ospf/expected.json",
        "juniper_junos/show_route_protocol_static_extensive/001_static/expected.json",
        "juniper_junos/show_route_receive-protocol_bgp_10.189.5.253/001_tables/expected.json",
        "juniper_junos/show_route_receive-protocol_bgp_10.64.4.4_10.64.4.4_32_extensive/001_target/expected.json",
        "juniper_junos/show_route_receive-protocol_bgp_10.64.4.4_192.168.225.0/001_target/expected.json",
        "juniper_junos/show_route_receive-protocol_bgp_10.64.4.4_extensive/001_paths/expected.json",
        "juniper_junos/show_route_receive-protocol_bgp_2001_db8_100__1_2001_db8_100___48_extensive/001_ipv6/expected.json",
        "juniper_junos/show_route_receive-protocol_bgp_2001_db8_7fc5_ca45__4/001_ipv6/expected.json",
        "juniper_junos/show_route_table_NF-TEST.inet6.0/001_wrapped/expected.json",
        "juniper_junos/show_route_table_TESTVPN.inet.0/001_stack/expected.json",
        "juniper_junos/show_route_table_TESTVPN.inet.0_192.168.51.1/001_reject/expected.json",
        "juniper_junos/show_route_table_inet.3/001_ldp/expected.json",
        "juniper_junos/show_route_table_inet.3/002_multipath/expected.json",
        "juniper_junos/show_route_table_inet.3_10.64.4.4/001_lookup/expected.json",
        "juniper_junos/show_route_table_mpls.0_label-switched-path_test_lsp_01/001_lsp/expected.json",
        "juniper_junos/show_route_table_mpls.0_label_118420/001_swap/expected.json",
        "juniper_junos/show_route_table_mpls.0_label_118420/002_operation/expected.json",
        # The QFX5100 prints the same Crypto Software Suite name and version twice.
        "juniper_junos/show_version/001_mx240/expected.json",
        "juniper_junos/show_version/002_qfx5100/expected.json",
        "juniper_junos/show_version/003_srx_cluster/expected.json",
        "juniper_junos/show_version/004_ex4550_multi_fpc/expected.json",
        # --- Linux ---
        # Two default routes use the same gateway and device in 001_mixed_routes.
        # Only the onlink flag differs.
        "linux/ip_route_show/001_mixed_routes/expected.json",
        "linux/ip_route_show/002_linkdown_routes/expected.json",
        "linux/ip_route_show_table_all/001_local/expected.json",
        # --- Nokia SR OS ---
        # BGP paths can share a next hop and have no path ID.
        "nokia_sros/show_router_bgp_routes_vpn-ipv4/001_vpn_routes/expected.json",
        # --- Palo Alto PAN-OS ---
        # Host and internal routes can share a prefix and next hop. Keep printed order.
        "paloalto_panos/show_routing_route/001_vr_handoff_mixed_routes/expected.json",
        "paloalto_panos/show_routing_route/002_host_and_internal_routes/expected.json",
        "paloalto_panos/show_routing_route/003_bgp_and_ospf_routes/expected.json",
        # --- Viptela ---
        # Ordered events can repeat or share a timestamp across peers.
        "viptela/show_control_connection-history/001_errors/expected.json",
        "viptela/show_reboot_history/001_activation/expected.json",
        # Connected paths lack a next-hop address and paths can share an interface.
        "viptela/show_ip_routes/001_bgp/expected.json",
        "viptela/show_ip_routes/002_multipath/expected.json",
        "viptela/show_ip_route/001_lab_manager/expected.json",
        "viptela/show_ip_route/002_lab_controller/expected.json",
        "viptela/show_ip_route/003_lab_validator/expected.json",
        "viptela/show_ip_route_vpn_0/001_lab_validator/expected.json",
    }
)

# Legacy fixtures that still use ``|`` in JSON object keys (rare). Prefer nesting over
# adding here.
_PIPE_IN_DICT_KEY_EXEMPT_EXPECTED_FILES: frozenset[str] = frozenset(
    {
        # VRP prints pipes inside opaque SNMP community names.
        "huawei_vrp/display_snmp-agent_community_read/001_views/expected.json",
        # Command regexes contain literal alternation operators.
        "iosxe/show_system_insecure_profile/001_modules/expected.json",
    }
)


def _discover_expected_json_files() -> list[Path]:
    """All ``expected.json`` paths under this directory (excluding ``_*`` OS dirs)."""
    paths: list[Path] = []
    for p in sorted(PARSERS_TEST_DIR.rglob("expected.json")):
        rel = p.relative_to(PARSERS_TEST_DIR)
        if rel.parts and rel.parts[0].startswith("_"):
            continue
        paths.append(p)
    return paths


@pytest.mark.parametrize(
    "expected_path",
    _discover_expected_json_files(),
    ids=lambda p: p.relative_to(PARSERS_TEST_DIR).as_posix(),
)
def test_expected_json_avoids_list_of_dicts(
    expected_path: Path,
) -> None:
    r"""Fail when a fixture contains a list whose elements are all dicts.

    Exempt entire ``expected.json`` files by adding their path (relative to
    ``tests/parsers/``) to ``_LIST_OF_DICTS_EXEMPT_EXPECTED_FILES`` with a comment.
    """
    rel = expected_path.relative_to(PARSERS_TEST_DIR).as_posix()
    data = json.loads(expected_path.read_text(encoding="utf-8"))
    violations = _find_list_of_dict_paths(data)
    if rel in _LIST_OF_DICTS_EXEMPT_EXPECTED_FILES:
        return
    if not violations:
        return
    lines = "\n".join(
        f"  - {_path_to_json_pointer(p) or '(document root)'}" for p in violations[:50]
    )
    more = ""
    if len(violations) > 50:
        more = f"\n  ... and {len(violations) - 50} more"
    msg = (
        f"{rel} contains list-of-dicts at JSON Pointer path(s). Prefer keyed "
        f"dicts per docs/01-design-principles.md section 4, or add the file path to "
        f"_LIST_OF_DICTS_EXEMPT_EXPECTED_FILES in test_fixture_json_conventions.py.\n"
        f"{lines}{more}"
    )
    pytest.fail(msg)


@pytest.mark.parametrize(
    "expected_path",
    _discover_expected_json_files(),
    ids=lambda p: p.relative_to(PARSERS_TEST_DIR).as_posix(),
)
def test_expected_json_avoids_pipe_in_dict_keys(
    expected_path: Path,
) -> None:
    r"""Fail when a fixture uses ``|`` in a JSON object key (composite-key smell).

    Exempt ``expected.json`` files via ``_PIPE_IN_DICT_KEY_EXEMPT_EXPECTED_FILES`` (see
    module docstring). String *values* may still contain ``|`` from the CLI.
    """
    rel = expected_path.relative_to(PARSERS_TEST_DIR).as_posix()
    data = json.loads(expected_path.read_text(encoding="utf-8"))
    violations = _find_dict_key_paths_with_pipe(data)
    if rel in _PIPE_IN_DICT_KEY_EXEMPT_EXPECTED_FILES:
        return
    if not violations:
        return
    lines = "\n".join(
        f"  - {_path_to_json_pointer(p) or '(document root)'}" for p in violations[:50]
    )
    more = ""
    if len(violations) > 50:
        more = f"\n  ... and {len(violations) - 50} more"
    msg = (
        f"{rel} uses '|' in JSON object key(s) at JSON Pointer path(s). Prefer nested "
        f"dicts per docs/01-design-principles.md section 4 (Nested keys vs. composite "
        f"string keys), or add the path to "
        f"_PIPE_IN_DICT_KEY_EXEMPT_EXPECTED_FILES in\n"
        f"test_fixture_json_conventions.py.\n"
        f"{lines}{more}"
    )
    pytest.fail(msg)
