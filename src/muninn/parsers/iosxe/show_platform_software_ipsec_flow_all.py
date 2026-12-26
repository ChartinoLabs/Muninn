"""Parse IOS-XE IPsec flows."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import cli_lines, named_blocks, read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_ipsec_flow_all import (
        ShowPlatformSoftwareIpsecFlowAllResultWithNulls,
    )

FlowId = Annotated[str, SchemaDoc("IPsec flow ID.")]


class Flow(TypedDict, total=False):
    """IPsec flow parameters and object state."""

    mode: str
    direction: str
    protocol: str
    spi: str
    local_ip_address: str
    remote_ip_address: str
    crypto_map_id: int
    spd_id: int
    cpp_spd_id: int
    ace_line_number: int
    qfp_sa_handle: int
    crypto_device_id: int
    ios_xe_interface_id: int
    interface_name: str
    use_path_mtu: bool | str
    object_state: str
    object_bind_state: str


class ShowPlatformSoftwareIpsecFlowAllResult(TypedDict):
    """Flows keyed by flow ID."""

    flows: dict[FlowId, Flow]


_NUMBERS = {
    "crypto map id": "crypto_map_id",
    "SPD id": "spd_id",
    "cpp SPD id": "cpp_spd_id",
    "ACE line number": "ace_line_number",
    "QFP SA handle": "qfp_sa_handle",
    "crypto device id": "crypto_device_id",
    "IOS XE interface id": "ios_xe_interface_id",
}
_LABELS = {
    **_NUMBERS,
    "mode": "mode",
    "direction": "direction",
    "protocol": "protocol",
    "SPI": "spi",
    "local IP addr": "local_ip_address",
    "remote IP addr": "remote_ip_address",
    "interface name": "interface_name",
    "use path MTU": "use_path_mtu",
    "object state": "object_state",
    "object bind state": "object_bind_state",
}


def _flow(rows: list[str]) -> Flow:
    seen: set[str] = set()
    for row in rows:
        label = " ".join(row.partition(":")[0].split())
        if label in seen:
            raise ValueError(f"Duplicate IPsec flow field: {row}")
        seen.add(label)
    fields = read_fields(rows, _LABELS, set(_NUMBERS.values()), strict=True)
    if not fields:
        raise ValueError("No IPsec flow parameters")
    flow = cast(Flow, fields)
    if "interface_name" in flow:
        flow["interface_name"] = canonical_interface_name(
            flow["interface_name"], os=OS.CISCO_IOSXE
        )
    if "use_path_mtu" in fields:
        value = str(fields["use_path_mtu"])
        flow["use_path_mtu"] = {"true": True, "false": False}.get(value.lower(), value)
    return flow


@register(
    OS.CISCO_IOSXE,
    r"show platform software ipsec (?P<location>\S+) (?P<switch>\S+) f0 flow all",
    doc_template="show platform software ipsec <location> <switch> f0 flow all",
)
class ShowPlatformSoftwareIpsecFlowAllParser(
    BaseParser[
        ShowPlatformSoftwareIpsecFlowAllResult,
        "ShowPlatformSoftwareIpsecFlowAllResultWithNulls",
    ]
):
    """Parse IPsec flows."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareIpsecFlowAllResult:
        """Keep outbound and inbound flows separate."""
        blocks = named_blocks(cli_lines(output), re.compile(r"=+\s+Flow id:\s*(\d+)"))
        return {"flows": {key: _flow(rows) for key, rows in blocks.items()}}
