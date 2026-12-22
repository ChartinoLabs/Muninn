"""Parse the IOS-XE DNS cache displayed by 'show hosts'."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_hosts import ShowHostsResultWithNulls

DnsName = Annotated[str, SchemaDoc("Hostname or reverse DNS lookup name.")]


class HostEntry(TypedDict):
    """DNS record for a cached name."""

    ttl: int
    record_class: str
    type: str
    addresses: list[str]


class ShowHostsResult(TypedDict):
    """Resolver settings and cached records keyed by name."""

    default_domain: NotRequired[str]
    name_servers: NotRequired[list[str]]
    hosts: dict[DnsName, HostEntry]


def _add_record(hosts: dict[str, HostEntry], line: str) -> None:
    """Group addresses of the same type using the shortest TTL."""
    fields = line.split()
    if (
        len(fields) != 5
        or not fields[1].isdecimal()
        or fields[2] != "IN"
        or fields[3] not in {"A", "PTR"}
    ):
        return
    name, ttl, record_class, record_type, data = fields
    entry = hosts.get(name)
    if entry is None:
        hosts[name] = {
            "ttl": int(ttl),
            "record_class": record_class,
            "type": record_type,
            "addresses": [data],
        }
    elif entry["type"] == record_type:
        entry["addresses"].append(data)
        entry["ttl"] = min(entry["ttl"], int(ttl))


@register(OS.CISCO_IOSXE, "show hosts")
class ShowHostsParser(BaseParser[ShowHostsResult, "ShowHostsResultWithNulls"]):
    """Parse DNS cache entries and resolver settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowHostsResult:
        """Return the resolver settings and DNS records."""
        result: ShowHostsResult = {"hosts": {}}
        in_table = False
        for raw in output.splitlines():
            line = raw.strip()
            if line.startswith("Default domain is "):
                domain = line.removeprefix("Default domain is ")
                if domain != "not set":
                    result["default_domain"] = domain
            elif line.startswith("Name servers are "):
                result["name_servers"] = (
                    line.removeprefix("Name servers are ").replace(",", " ").split()
                )
            elif line.split() == ["NAME", "TTL", "CLASS", "TYPE", "DATA/ADDRESS"]:
                in_table = True
            elif in_table:
                _add_record(result["hosts"], line)
        if not in_table:
            msg = "Missing DNS cache header"
            raise ValueError(msg)
        return result
