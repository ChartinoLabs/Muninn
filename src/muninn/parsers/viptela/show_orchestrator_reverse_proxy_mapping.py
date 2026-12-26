"""Parse Viptela reverse proxy endpoint mappings."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._sdwan import insert, read_row
from muninn.parsers.iosxe._sdwan_tables import missing, number, table_rows
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.viptela.show_orchestrator_reverse_proxy_mapping import (
        ShowOrchestratorReverseProxyMappingResultWithNulls,
    )

Uuid = Annotated[str, SchemaDoc("UUID in the orchestrator mapping table.")]
PrivateIp = Annotated[str, SchemaDoc("Private IPv4 or IPv6 address.")]
PrivatePort = Annotated[str, SchemaDoc("Private port number.")]


class ProxyEndpoint(TypedDict):
    """Public endpoint of a reverse proxy mapping."""

    proxy_ip: str
    proxy_port: NotRequired[int]


class ShowOrchestratorReverseProxyMappingResult(TypedDict):
    """Proxy endpoints by UUID, private address, and private port."""

    mappings: dict[Uuid, dict[PrivateIp, dict[PrivatePort, ProxyEndpoint]]]


@register(OS.CISCO_VIPTELA, "show orchestrator reverse-proxy-mapping")
class ShowOrchestratorReverseProxyMappingParser(
    BaseParser[
        ShowOrchestratorReverseProxyMappingResult,
        "ShowOrchestratorReverseProxyMappingResultWithNulls",
    ]
):
    """Read IPv4 and IPv6 proxy mappings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowOrchestratorReverseProxyMappingResult:
        """Keep all ports for each private address."""
        rows = table_rows(output, "UUID PRIVATE IP PORT PROXY IP PORT")
        result = ShowOrchestratorReverseProxyMappingResult(mappings={})
        while rows:
            row = read_row(
                rows, r"(\S+)\s+([\da-fA-F:.]+)\s+(\d+)\s+([\da-fA-F:.]+)(?:\s+(\S+))?"
            )
            ports = result["mappings"].setdefault(row[1], {}).setdefault(row[2], {})
            endpoint = ProxyEndpoint(proxy_ip=row[4])
            if not missing(row[5]):
                endpoint["proxy_port"] = number(row[5], row[0])
            insert(ports, row[3], endpoint, row[0])
        return result
