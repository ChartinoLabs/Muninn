"""Parse IOS-XE show snmp engineID."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_snmp_engineid import ShowSnmpEngineidResultWithNulls

EngineAddress = Annotated[str, SchemaDoc("Remote SNMP engine's IP address.")]
DestinationPort = Annotated[str, SchemaDoc("Destination port number.")]


class ShowSnmpEngineidResult(TypedDict):
    """Fields reported by show snmp engineID."""

    local_engine_id: str
    remote_engines: NotRequired[dict[EngineAddress, dict[DestinationPort, str]]]


@register(OS.CISCO_IOSXE, r"show snmp engineID")
class ShowSnmpEngineidParser(
    BaseParser[ShowSnmpEngineidResult, "ShowSnmpEngineidResultWithNulls"]
):
    """Parse show snmp engineID."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SNMP})

    @classmethod
    def parse(cls, output: str) -> ShowSnmpEngineidResult:
        """Extract structured data from the CLI reply."""
        local = re.search(r"Local SNMP engineID:\s*(\S+)", output)
        if not local:
            msg = "Missing local SNMP engine ID"
            raise ValueError(msg)
        remote: dict[str, dict[str, str]] = {}
        for engine, address, port in re.findall(
            r"(?m)^\s*([0-9A-Fa-f]+)\s+(?:remote\s+)?(\S+)\s+(\d+)\s*$", output
        ):
            remote.setdefault(address, {})[port] = engine
        result = ShowSnmpEngineidResult(local_engine_id=local[1])
        if remote or re.search(r"(?im)^\s*Remote\s+Engine\s+ID\b", output):
            result["remote_engines"] = remote
        return result
