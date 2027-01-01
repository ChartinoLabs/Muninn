"""Parse 'interface wireless print terse' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._print_rows import named_rows, print_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.interface_wireless_print_terse import (
        InterfaceWirelessPrintTerseResultWithNulls,
    )


class WirelessInterface(TypedDict):
    """Wireless settings for a physical radio or a virtual interface."""

    flags: NotRequired[list[str]]
    mtu: NotRequired[int | str]
    l2mtu: NotRequired[int]
    mac_address: str
    arp: str
    disable_running_check: NotRequired[bool]
    interface_type: str
    radio_name: NotRequired[str]
    master_interface: NotRequired[str]
    mode: str
    ssid: NotRequired[str]
    area: NotRequired[str]
    frequency_mode: NotRequired[str]
    country: NotRequired[str]
    installation: NotRequired[str]
    antenna_gain: NotRequired[int]
    frequency: NotRequired[int | str]
    band: NotRequired[str]
    channel_width: NotRequired[str]
    secondary_frequency: NotRequired[int | str]
    scan_list: NotRequired[str]
    wireless_protocol: NotRequired[str]
    rate_set: NotRequired[str]
    supported_rates_b: NotRequired[list[str]]
    supported_rates_a_g: NotRequired[list[str]]
    basic_rates_b: NotRequired[list[str]]
    basic_rates_a_g: NotRequired[list[str]]
    max_station_count: NotRequired[int]
    distance: NotRequired[int | str]
    tx_power_mode: NotRequired[str]
    vlan_mode: str
    vlan_id: NotRequired[int]
    wds_mode: str
    wds_default_bridge: str
    wds_default_cost: NotRequired[int]
    wds_cost_range: str
    wds_ignore_ssid: NotRequired[bool]
    update_stats_interval: str
    bridge_mode: str
    default_authentication: NotRequired[bool]
    default_forwarding: NotRequired[bool]
    default_ap_tx_limit: NotRequired[int]
    default_client_tx_limit: NotRequired[int]
    wmm_support: str
    hide_ssid: NotRequired[bool]
    security_profile: str
    wps_mode: str
    station_roaming: str
    disconnect_timeout: NotRequired[str]
    on_fail_retry_time: NotRequired[str]
    preamble_mode: NotRequired[str]
    compression: NotRequired[bool]
    allow_sharedkey: NotRequired[bool]
    station_bridge_clone_mac: str
    ampdu_priorities: NotRequired[list[str]]
    ampdu_subframes: NotRequired[int | str]
    guard_interval: NotRequired[str]
    ht_supported_mcs: NotRequired[list[str]]
    ht_basic_mcs: NotRequired[list[str]]
    vht_supported_mcs: NotRequired[list[str]]
    vht_basic_mcs: NotRequired[list[str]]
    tx_chains: NotRequired[list[str]]
    rx_chains: NotRequired[list[str]]
    amsdu_limit: NotRequired[int]
    amsdu_threshold: NotRequired[int]
    tdma_debug: NotRequired[int]
    tdma_test_mode: NotRequired[int]
    tdma_hw_test_mode: NotRequired[str]
    tdma_override_rate: NotRequired[str]
    tdma_override_size: NotRequired[int]
    tdma_period_size: NotRequired[int]
    nv2_queue_count: NotRequired[int]
    nv2_qos: NotRequired[str]
    nv2_cell_radius: NotRequired[int]
    nv2_security: NotRequired[str]
    nv2_preshared_key: NotRequired[str]
    nv2_mode: NotRequired[str]
    nv2_downlink_ratio: NotRequired[int]
    nv2_sync_secret: NotRequired[str]
    hw_retries: NotRequired[int]
    frame_lifetime: NotRequired[int]
    adaptive_noise_immunity: NotRequired[str]
    hw_fragmentation_threshold: NotRequired[int | str]
    hw_protection_mode: NotRequired[str]
    hw_protection_threshold: NotRequired[int]
    frequency_offset: NotRequired[int]
    rate_selection: NotRequired[str]
    multicast_helper: str
    multicast_buffering: str
    keepalive_frames: NotRequired[str]
    skip_dfs_channels: NotRequired[str]


class InterfaceWirelessPrintTerseResult(TypedDict):
    """Wireless interfaces by name."""

    interfaces: dict[InterfaceName, WirelessInterface]


@register(OS.MIKROTIK_ROUTEROS, "interface wireless print terse without-paging")
@register(OS.MIKROTIK_ROUTEROS, "interface wireless print terse")
class InterfaceWirelessPrintTerseParser(
    BaseParser[
        InterfaceWirelessPrintTerseResult, "InterfaceWirelessPrintTerseResultWithNulls"
    ]
):
    """Read physical and virtual wireless interfaces."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.WIRELESS}
    )

    @classmethod
    def parse(cls, output: str) -> InterfaceWirelessPrintTerseResult:
        """Parse 'interface wireless print terse' output."""
        return {
            "interfaces": named_rows(
                print_rows(output, slash_labels=True),
                WirelessInterface,
                interfaces=True,
                none_settings=("adaptive_noise_immunity", "hw_protection_mode"),
            )
        }
