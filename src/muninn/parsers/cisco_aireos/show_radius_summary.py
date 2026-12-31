"""Parse 'show radius summary' on Cisco AireOS."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aaa import server_summary
from muninn.parsers.cisco_aireos._aireos import (
    Field,
    ServerIndex,
    quantity,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_radius_summary import (
        ShowRadiusSummaryResultWithNulls,
    )


class FallbackTest(TypedDict, total=False):
    """Fallback probe settings."""

    interval_seconds: int
    test_mode: str
    probe_user_name: str


class Server(TypedDict, total=False):
    """Server settings for one function."""

    server_address: str
    port: int
    state: str
    timeout: int
    mgmt_timeout: int
    marker: str
    type: str
    rfc3576: str
    ipsec_state: str
    profile_name: str
    radius_region_string: str


class ShowRadiusSummaryResult(TypedDict, total=False):
    """RADIUS settings and servers by function."""

    vendor_id_backward_compatibility: str
    call_station_id_case: str
    accounting_call_station_id_type: str
    auth_call_station_id_type: str
    extended_source_ports_support: str
    aggressive_failover: str
    keywrap: str
    authentication_mac_delimiter: str
    accounting_mac_delimiter: str
    radius_authentication_framed_mtu_bytes: int
    ap_events_accounting: str
    fallback_test: FallbackTest
    authentication_servers: dict[ServerIndex, Server]
    accounting_servers: dict[ServerIndex, Server]


_LABELS: dict[str, Field] = {
    "Vendor Id Backward Compatibility": "vendor_id_backward_compatibility",
    "Call Station Id Case": "call_station_id_case",
    "Accounting Call Station Id Type": "accounting_call_station_id_type",
    "Auth Call Station Id Type": "auth_call_station_id_type",
    "Extended Source Ports Support": "extended_source_ports_support",
    "Aggressive Failover": "aggressive_failover",
    "Keywrap": "keywrap",
    "MAC Delimiter for Authentication Messages": "authentication_mac_delimiter",
    "MAC Delimiter for Accounting Messages": "accounting_mac_delimiter",
    "RADIUS Authentication Framed-MTU": (
        "radius_authentication_framed_mtu_bytes",
        quantity("Bytes"),
    ),
    "AP Events Accounting": "ap_events_accounting",
}

_SECTIONS = {
    "Authentication Servers": "authentication_servers",
    "Accounting Servers": "accounting_servers",
}
_FALLBACK: dict[str, Field] = {
    "Interval (in seconds)": ("interval_seconds", int),
    "Test Mode": "test_mode",
    "Probe User Name": "probe_user_name",
}
_HEADER = (
    "Idx Type Server Address Port State Tout MgmtTout RFC3576 "
    "IPSec - state/Profile Name/RadiusRegionString"
)
_COLUMNS: tuple[Field, ...] = (
    "marker",
    "type",
    "server_address",
    ("port", int),
    "state",
    ("timeout", int),
    ("mgmt_timeout", int),
    "rfc3576",
    "ipsec_state",
    "profile_name",
    "radius_region_string",
)
_ROW = (
    r"(\d+)\s+(?:(\*)\s+)?(?!\*)(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+"
    r"(\S+)\s+(\S+)\s+(\S+)\s+(?:(.+?)\s+-\s*([^/]*?)/\s*(.*)|-)"
)


@register(OS.CISCO_AIREOS, "show radius summary")
class ShowRadiusSummaryParser(
    BaseParser[ShowRadiusSummaryResult, "ShowRadiusSummaryResultWithNulls"]
):
    """Parse 'show radius summary'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.AAA})

    @classmethod
    def parse(cls, output: str) -> ShowRadiusSummaryResult:
        """Read the fallback test and each server table independently."""
        result = server_summary(
            output,
            labels=_LABELS,
            fallback=_FALLBACK,
            titles=_SECTIONS,
            header=_HEADER,
            pattern=_ROW,
            columns=_COLUMNS,
        )
        return cast(ShowRadiusSummaryResult, result)
