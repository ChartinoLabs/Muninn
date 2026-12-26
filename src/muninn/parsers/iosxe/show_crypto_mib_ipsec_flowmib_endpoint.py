"""Parse IOS-XE `show crypto mib ipsec flowmib endpoint` output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._security import has_value
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_mib_ipsec_flowmib_endpoint import (
        ShowCryptoMibIpsecFlowmibEndpointResultWithNulls,
    )


EndpointIndex = Annotated[str, SchemaDoc("IPsec endpoint index.")]


class Endpoint(TypedDict):
    """Flow MIB endpoint fields."""

    local_type: NotRequired[str]
    local_address: NotRequired[str]
    protocol: NotRequired[int]
    local_port: NotRequired[int]
    remote_type: NotRequired[str]
    remote_address: NotRequired[str]
    remote_port: NotRequired[int]


class ShowCryptoMibIpsecFlowmibEndpointResult(TypedDict):
    """IPsec endpoints by VRF and index."""

    vrfs: dict[VrfName, dict[EndpointIndex, Endpoint]]


_FIELDS = {
    "Local type": "local_type",
    "Local address": "local_address",
    "Protocol": "protocol",
    "Local port": "local_port",
    "Remote type": "remote_type",
    "Remote address": "remote_address",
    "Remote port": "remote_port",
}


def _endpoint(rows: list[str]) -> Endpoint:
    values: dict[str, str | int] = {}
    for row in rows:
        label, sep, value = row.partition(":")
        field = _FIELDS.get(label)
        if not sep or not field or not value.strip():
            raise ValueError(f"Invalid endpoint field: {row}")
        value = value.strip()
        if not has_value(value):
            continue
        if field in {"local_port", "remote_port", "protocol"}:
            if not value.isdecimal():
                raise ValueError(f"Invalid endpoint number: {row}")
            add(values, field, int(value), row)
        else:
            add(values, field, value, row)
    return cast(Endpoint, values)


@register(OS.CISCO_IOSXE, "show crypto mib ipsec flowmib endpoint")
class ShowCryptoMibIpsecFlowmibEndpointParser(
    BaseParser[
        ShowCryptoMibIpsecFlowmibEndpointResult,
        "ShowCryptoMibIpsecFlowmibEndpointResultWithNulls",
    ]
):
    """Read show crypto mib ipsec flowmib endpoint output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowCryptoMibIpsecFlowmibEndpointResult:
        """Parse the CLI output."""
        vrfs: dict[str, dict[str, Endpoint]] = {}
        for header, body in blocks(cli_lines(output), r"vrf\s+(\S+)"):
            entries: dict[str, Endpoint] = {}
            for index, rows in blocks(body, r"Index:\s+(\d+)"):
                if not rows:
                    raise ValueError(f"Missing endpoint fields: {index[0]}")
                add(entries, index[1], _endpoint(rows), index[0])
            add(vrfs, header[1], entries, header[0])
        if not any(vrfs.values()):
            raise ValueError("Missing IPsec endpoints")
        return ShowCryptoMibIpsecFlowmibEndpointResult(vrfs=vrfs)
