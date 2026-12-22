"""Parse ``show control local-properties`` on Cisco SD-WAN Manager and Controller."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.viptela._common import EMPTY, key_values, tables
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.viptela.show_control_local_properties import (
        ShowControlLocalPropertiesResultWithNulls,
    )

VbondIndex = Annotated[str, SchemaDoc("vBond peer index.")]
Instance = Annotated[str, SchemaDoc("WAN interface instance.")]


class VbondPeer(TypedDict):
    """A Validator this node knows of."""

    ip: str
    port: int


class WanInterface(TypedDict):
    """One control-plane WAN interface instance."""

    interface: str
    public_ipv4: str
    public_port: int
    private_ipv4: str
    private_ipv6: str
    private_port: int
    vsmart_connections: int
    vmanage_connections: int
    color: str
    state: str
    last_connection: str


class ShowControlLocalPropertiesResult(TypedDict):
    """Identity, certificates and control-plane settings of this node."""

    personality: NotRequired[str]
    sp_organization_name: NotRequired[str]
    organization_name: NotRequired[str]
    root_ca_chain_status: NotRequired[str]
    root_ca_crl_status: NotRequired[str]
    certificate_status: NotRequired[str]
    certificate_validity: NotRequired[str]
    certificate_not_valid_before: NotRequired[str]
    certificate_not_valid_after: NotRequired[str]
    dns_name: NotRequired[str]
    site_id: NotRequired[int]
    domain_id: NotRequired[int]
    protocol: NotRequired[str]
    tls_port: NotRequired[int]
    system_ip: NotRequired[str]
    chassis_number: NotRequired[str]
    serial_number: NotRequired[str]
    subject_serial_number: NotRequired[str]
    cloud_hosted: NotRequired[bool]
    token: NotRequired[str]
    retry_interval: NotRequired[str]
    no_activity_exp_interval: NotRequired[str]
    dns_cache_ttl: NotRequired[str]
    port_hopped: NotRequired[bool]
    time_since_last_port_hop: NotRequired[str]
    cdb_locked: NotRequired[bool]
    mrf_management_region: NotRequired[bool]
    region_id_set: NotRequired[str]
    number_vbond_peers: NotRequired[int]
    vbond_peers: NotRequired[dict[VbondIndex, VbondPeer]]
    number_active_wan_interfaces: NotRequired[int]
    wan_interfaces: NotRequired[dict[Instance, WanInterface]]


_RENAME = {
    "chassis-num/unique-id": "chassis_number",
    "serial-num": "serial_number",
    "subject-serial-num": "subject_serial_number",
}
_INTS = {
    "site_id",
    "domain_id",
    "tls_port",
    "number_vbond_peers",
    "number_active_wan_interfaces",
}
_BOOLS = {"cloud_hosted", "port_hopped", "cdb_locked", "mrf_management_region"}
_FIELDS = frozenset(ShowControlLocalPropertiesResult.__annotations__)


def _vbond_peers(rows: list[list[str]]) -> dict[str, VbondPeer]:
    return {
        row[0]: VbondPeer(ip=row[1], port=int(row[2])) for row in rows if len(row) == 3
    }


def _wan(rows: list[list[str]]) -> dict[str, WanInterface]:
    wan = {}
    for row in rows:
        if len(row) != 11:
            continue
        vs, _, vm = row[7].partition("/")
        wan[row[0]] = WanInterface(
            interface=row[1],
            public_ipv4=row[2],
            public_port=int(row[3]),
            private_ipv4=row[4],
            private_ipv6=row[5],
            private_port=int(row[6]),
            vsmart_connections=int(vs),
            vmanage_connections=int(vm),
            color=row[8],
            state=row[9],
            last_connection=row[10],
        )
    return wan


def _value(name: str, value: str) -> object:
    """Convert one property; None when it cannot be read."""
    if name in _INTS:
        return int(value) if value.isdigit() else None
    if name in _BOOLS:
        if value.lower() in {"yes", "true", "no", "false"}:
            return value.lower() in {"yes", "true"}
        return None
    return value


@register(OS.CISCO_VIPTELA, "show control local-properties")
class ShowControlLocalPropertiesParser(
    BaseParser[
        ShowControlLocalPropertiesResult, "ShowControlLocalPropertiesResultWithNulls"
    ]
):
    """Read the node's control properties, Validator peers and WAN interfaces."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowControlLocalPropertiesResult:
        """Map each property line, then the two tables."""
        result: dict[str, object] = {}
        for key, value in key_values(output).items():
            name = _RENAME.get(key, key.replace("-", "_"))
            if name in _FIELDS and value not in EMPTY:
                converted = _value(name, value)
                if converted is not None:
                    result[name] = converted
        for header, rows in tables(output):
            if header.split()[:3] == ["INDEX", "IP", "PORT"]:
                result["vbond_peers"] = _vbond_peers(rows)
            elif "INSTANCE" in header and "COLOR" in header:
                result["wan_interfaces"] = _wan(rows)
        if result.get("number_vbond_peers") == 0:
            result.setdefault("vbond_peers", {})
        if result.get("number_active_wan_interfaces") == 0:
            result.setdefault("wan_interfaces", {})
        if "personality" not in result and "system_ip" not in result:
            raise ValueError("No control properties in the output")
        return cast("ShowControlLocalPropertiesResult", result)
