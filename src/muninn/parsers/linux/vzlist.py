"""Parse Linux vzlist output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._guest_table import counts, guest_rows

if TYPE_CHECKING:
    from muninn.nulls.linux.vzlist import VzlistResultWithNulls

ContainerId = Annotated[str, SchemaDoc("OpenVZ container ID.")]


class Container(TypedDict, total=False):
    """Process count, status, IP address, and hostname."""

    nproc: int
    status: str
    ip_addr: str
    hostname: str


class VzlistResult(TypedDict):
    """OpenVZ containers by CTID."""

    containers: dict[ContainerId, Container]


@register(OS.LINUX, "vzlist")
class VzlistParser(BaseParser[VzlistResult, "VzlistResultWithNulls"]):
    """Parse vzlist on Linux."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> VzlistResult:
        """Read the CLI output."""
        containers: dict[str, Container] = {}
        for m in guest_rows(
            output,
            "vzlist",
            "CTID NPROC STATUS IP_ADDR HOSTNAME",
            r"(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)",
        ):
            entry = cast(Container, counts(m, nproc=m[2]))
            if populated(m[3]):
                entry["status"] = m[3]
            if populated(m[4]):
                entry["ip_addr"] = m[4]
            if populated(m[5]):
                entry["hostname"] = m[5]
            containers[m[1]] = entry
        return {"containers": containers}
