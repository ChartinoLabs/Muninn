"""Parse IOS-XE nslookup answers."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._routing import add
from muninn.parsers.iosxe._security import IP_ADDRESS, NUMBER, Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.nslookup import NslookupResultWithNulls

DomainName = Annotated[str, SchemaDoc("DNS name as printed in the answer.")]


class NslookupResult(TypedDict):
    """Resolver, aliases, and address records grouped by name."""

    server: str
    server_address: str
    server_port: NotRequired[int]
    authoritative: NotRequired[bool]
    canonical_names: NotRequired[dict[DomainName, str]]
    addresses: dict[DomainName, list[str]]


@register(
    OS.CISCO_IOSXE,
    r"nslookup (?:(?P<option>[^\s|]+) )??(?P<domain>[^\s|]+)"
    rf"(?: (?P<server>{IP_ADDRESS}))?",
    doc_template="nslookup [<option>] <domain> [<server>]",
)
class NslookupParser(BaseParser[NslookupResult, "NslookupResultWithNulls"]):
    """Parse nslookup with or without a server and query option."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> NslookupResult:
        """Read the resolver and retain each answer in display order."""
        lines = Lines(output, r"nslookup .+")
        server = lines.expect(r"Server:\s+(\S+)")
        address = lines.expect(rf"Address:\s+({IP_ADDRESS})#{NUMBER}")
        result = NslookupResult(
            server=server[1],
            server_address=address[1],
            addresses={},
        )
        if address[2]:
            result["server_port"] = int(address[2])
        if lines.take("Non-authoritative answer:"):
            result["authoritative"] = False
        while lines.rows:
            if len(lines.rows) > 1 and lines.rows[1].startswith("canonical name = "):
                name = lines.expect(r"\S+")[0]
                lines.rows[0] = f"{name} {lines.rows[0]}"
            if not (alias := lines.take(r"(\S+)\s+canonical name = (\S+)")):
                break
            add(result.setdefault("canonical_names", {}), alias[1], alias[2], alias[0])
        while lines.rows:
            name = lines.expect(r"Name:\s+(\S+)")[1]
            ip = lines.expect(rf"Address:\s+({IP_ADDRESS})")[1]
            result["addresses"].setdefault(name, []).append(ip)
        if not result["addresses"]:
            raise ValueError("Missing nslookup answer")
        return result
