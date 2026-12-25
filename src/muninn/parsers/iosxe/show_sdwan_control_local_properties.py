"""Parser for 'show sdwan control local-properties' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._fhs import NUMBER
from ._fields import add, cli_lines
from ._sdwan import read_row
from ._sdwan_tables import missing, table_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_control_local_properties import (
        ShowSdwanControlLocalPropertiesResultWithNulls,
    )

VbondIndex = Annotated[str, SchemaDoc("vBond peer index.")]


class VbondPeer(TypedDict):
    """Schema for one configured vBond (Validator) address."""

    ip: str
    port: NotRequired[int]


class WanInterface(TypedDict):
    """Schema for one WAN (TLOC) interface."""

    public_ipv4: str
    public_port: int
    private_ipv4: str
    private_ipv6: str
    private_port: int
    vsmarts_vmanages: str
    color: str
    state: str
    max_controllers: int
    restrict_control_stun: str
    last_resort_low_bandwidth: str
    last_connection: str
    spi_time_remaining: str
    nat_type: str
    vmanage_connection_preference: int
    region_ids: NotRequired[str]
    bind_interface: NotRequired[str]


class ShowSdwanControlLocalPropertiesResult(TypedDict):
    """Schema for 'show sdwan control local-properties' parsed output.

    Field names are the device's, with "-" and "/" replaced by "_". Values the
    device prints as N/A, Not Applicable or "No certificate installed" are left out.
    """

    personality: NotRequired[str]
    sp_organization_name: NotRequired[str]
    organization_name: NotRequired[str]
    root_ca_chain_status: NotRequired[str]
    root_ca_crl_status: NotRequired[str]
    certificate_status: NotRequired[str]
    certificate_validity: NotRequired[str]
    certificate_not_valid_before: NotRequired[str]
    certificate_not_valid_after: NotRequired[str]
    enterprise_cert_status: NotRequired[str]
    enterprise_cert_validity: NotRequired[str]
    enterprise_cert_not_valid_before: NotRequired[str]
    enterprise_cert_not_valid_after: NotRequired[str]
    dns_name: NotRequired[str]
    site_id: NotRequired[int]
    domain_id: NotRequired[int]
    protocol: NotRequired[str]
    tls_port: NotRequired[int]
    system_ip: NotRequired[str]
    chassis_num_unique_id: NotRequired[str]
    serial_num: NotRequired[str]
    subject_serial_num: NotRequired[str]
    enterprise_serial_num: NotRequired[str]
    token: NotRequired[str]
    keygen_interval: NotRequired[str]
    retry_interval: NotRequired[str]
    no_activity_exp_interval: NotRequired[str]
    dns_cache_ttl: NotRequired[str]
    port_hopped: NotRequired[bool]
    time_since_last_port_hop: NotRequired[str]
    embargo_check: NotRequired[str]
    device_role: NotRequired[str]
    region_id_set: NotRequired[str]
    mrf_migration_mode: NotRequired[str]
    mrf_management_region: NotRequired[str]
    number_vbond_peers: NotRequired[int]
    vbond_peers: NotRequired[dict[VbondIndex, VbondPeer]]
    number_active_wan_interfaces: NotRequired[int]
    wan_interfaces: NotRequired[dict[InterfaceName, WanInterface]]


_FIELD_RE = re.compile(r"^(?P<key>[a-z][a-z0-9/-]*)\s+(?P<value>\S.*?)\s*$")
_VBOND_RE = re.compile(
    rf"^(?P<index>\d+)\s+(?P<ip>{IPV4_ADDRESS}|[\da-fA-F:]+)\s+(?P<port>\d+)$"
)
_WAN_RE = re.compile(
    r"^(?P<interface>[A-Za-z][\w/.:-]*\d)\s+(?P<pub4>\S+)\s+(?P<pubport>\d+)\s+"
    r"(?P<priv4>\S+)\s+(?P<priv6>\S+)\s+(?P<privport>\d+)\s+(?P<vsvm>\d+/\d+)\s+"
    r"(?P<color>\S+)\s+(?P<state>\S+)\s+(?P<max>\d+)\s+(?P<restrict>\S+)\s+"
    r"(?P<lrlb>\S+)\s+(?P<last>\S+)\s+(?P<spi>\S+)\s+(?P<nat>\S+)\s+(?P<pref>\d+)"
    r"(?:\s+(?P<reg>\S+))?(?:\s+(?P<bind>\S+))?\s*$"
)
_INTEGERS = {
    "site_id",
    "domain_id",
    "tls_port",
    "number_vbond_peers",
    "number_active_wan_interfaces",
}
_ABSENT = {"-", "--", "N/A", "Not Applicable", "No certificate installed"}


def _wan(match: re.Match[str]) -> WanInterface:
    entry = WanInterface(
        public_ipv4=match["pub4"],
        public_port=int(match["pubport"]),
        private_ipv4=match["priv4"],
        private_ipv6=match["priv6"],
        private_port=int(match["privport"]),
        vsmarts_vmanages=match["vsvm"],
        color=match["color"],
        state=match["state"],
        max_controllers=int(match["max"]),
        restrict_control_stun=match["restrict"],
        last_resort_low_bandwidth=match["lrlb"],
        last_connection=match["last"],
        spi_time_remaining=match["spi"],
        nat_type=match["nat"],
        vmanage_connection_preference=int(match["pref"]),
    )
    if match["reg"] and match["reg"] not in _ABSENT:
        entry["region_ids"] = match["reg"]
    if match["bind"] and match["bind"] not in _ABSENT:
        entry["bind_interface"] = match["bind"]
    return entry


def _add_property(result: dict[str, object], match: re.Match[str]) -> None:
    key = re.sub(r"[-/]", "_", match["key"])
    value = match["value"]
    if (
        key not in ShowSdwanControlLocalPropertiesResult.__annotations__
        or value in _ABSENT
    ):
        return
    if key in _INTEGERS:
        if value.isdigit():
            result[key] = int(value)
    elif key == "port_hopped":
        if value.upper() in {"TRUE", "FALSE"}:
            result[key] = value.upper() == "TRUE"
    else:
        result[key] = value


def _summary(lines: list[str]) -> ShowSdwanControlLocalPropertiesResult:
    result: dict[str, object] = {}
    for line in lines:
        match = _FIELD_RE.match(line)
        if not match:
            raise ValueError(f"Unexpected local property: {line}")
        key = re.sub(r"[-/]", "_", match["key"])
        if missing(match["value"]) or match["value"] in _ABSENT:
            continue
        if key in result:
            raise ValueError(f"Duplicate local property: {line}")
        _add_property(result, match)
        if key not in result:
            raise ValueError(f"Invalid local property: {line}")
    if not result:
        raise ValueError("Missing local properties")
    return cast(ShowSdwanControlLocalPropertiesResult, result)


def _vbond_table(output: str) -> dict[str, VbondPeer]:
    rows = table_rows(output, "INDEX IP PORT")
    peers: dict[str, VbondPeer] = {}
    while rows:
        row = read_row(
            rows,
            rf"(\d+)\s+({IPV4_ADDRESS}|[\da-fA-F]*:[\da-fA-F:]+)(?:\s+({NUMBER}))?",
        )
        entry = VbondPeer(ip=row[2])
        if row[3] and row[3].isdecimal():
            entry["port"] = int(row[3])
        add(peers, row[1], entry, row[0])
    return peers


@register(OS.CISCO_IOSXE, "show sd-routing control local-properties summary")
@register(OS.CISCO_IOSXE, "show sd-routing control local-properties vbond")
@register(OS.CISCO_IOSXE, "show sdwan control local-properties")
class ShowSdwanControlLocalPropertiesParser(
    BaseParser[
        ShowSdwanControlLocalPropertiesResult,
        "ShowSdwanControlLocalPropertiesResultWithNulls",
    ]
):
    """Parser for 'show sdwan control local-properties' command.

    Example output:
        personality                       vedge
        organization-name                 example-org
        certificate-status                Installed
        system-ip                         1.1.1.11
        number-vbond-peers                1

        INDEX   IP                                      PORT
        0       10.10.0.13                              12346
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanControlLocalPropertiesResult:
        """Parse 'show sdwan control local-properties' output."""
        result: dict[str, object] = {}
        lines = cli_lines(output)
        if re.search(
            r"(?im)show sd-routing control local-properties summary\s*$", output
        ):
            return _summary(lines)
        if lines and " ".join(lines[0].split()) == "INDEX IP PORT":
            return ShowSdwanControlLocalPropertiesResult(
                vbond_peers=_vbond_table(output)
            )
        for line in lines:
            if match := _VBOND_RE.match(line):
                peers = cast(dict[str, VbondPeer], result.setdefault("vbond_peers", {}))
                peers[match["index"]] = VbondPeer(
                    ip=match["ip"], port=int(match["port"])
                )
            elif match := _WAN_RE.match(line):
                wans = cast(
                    dict[str, WanInterface], result.setdefault("wan_interfaces", {})
                )
                wans[match["interface"]] = _wan(match)
            elif match := _FIELD_RE.match(line):
                _add_property(result, match)
        if result.get("number_vbond_peers") == 0:
            result.setdefault("vbond_peers", {})
        if result.get("number_active_wan_interfaces") == 0:
            result.setdefault("wan_interfaces", {})
        if not result:
            msg = "No SD-WAN local properties parsed"
            raise ValueError(msg)
        return cast(ShowSdwanControlLocalPropertiesResult, result)
