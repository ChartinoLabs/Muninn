"""Parse Check Point Gaia 'show dns' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.checkpoint_gaia._gaia_fields import lines, table
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.checkpoint_gaia.show_dns import ShowDnsResultWithNulls


class ShowDnsResult(TypedDict, total=False):
    """Domain and DNS servers in printed order."""

    domain: str
    dns_servers: list[str]


@register(OS.CHECKPOINT_GAIA, "show dns")
class ShowDnsParser(BaseParser[ShowDnsResult, "ShowDnsResultWithNulls"]):
    """Parse 'show dns'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowDnsResult:
        """Parse the output of 'show dns'."""
        rows = lines(output, cls.command)
        result = ShowDnsResult()
        seen_domain = False
        for row in table(rows, "Name Value", title="DNS setup"):
            match = re.fullmatch(r"(Domain|DNS server)(?:\s+(.+))?", row.strip())
            if not match:
                raise ValueError(f"Invalid DNS row: {row}")
            label, value = match.groups()
            if label == "Domain":
                if seen_domain:
                    raise ValueError(f"Duplicate domain: {row}")
                seen_domain = True
            if not populated(value):
                continue
            if len(value.split()) != 1:
                raise ValueError(f"Invalid DNS value: {row}")
            if label == "Domain":
                result["domain"] = value
            else:
                result.setdefault("dns_servers", []).append(value)
        if not result:
            raise ValueError("No DNS values found")
        return result
