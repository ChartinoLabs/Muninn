"""Parse IOS-XE show software authenticity keys output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_software_authenticity_keys import (
        ShowSoftwareAuthenticityKeysResultWithNulls,
    )


KeyNumber = Annotated[str, SchemaDoc("Public key number.")]


class PublicKey(TypedDict):
    """Public key metadata and colon-separated modulus."""

    key_type: str
    role: str
    public_key_algorithm: str
    modulus_bytes: NotRequired[int]
    modulus: str
    exponent_bytes: NotRequired[int]
    exponent: NotRequired[str]
    key_version: str
    product_name: str


class ShowSoftwareAuthenticityKeysResult(TypedDict):
    """Software authenticity keys by number."""

    keys: dict[KeyNumber, PublicKey]


def _key(lines: Lines) -> PublicKey:
    lines.expect("-+")
    kind = lines.expect(r"Key Type\s*:\s*(.+?)\s+\((.+)\)")
    algorithm = lines.expect(r"Public Key Algorithm\s*:\s*(.+)")[1]
    size = lines.expect(rf"Modulus \({NUMBER} bytes\)\s*:")
    chunks = []
    while part := lines.take(r"(?:[a-fA-F0-9]{2}:)+"):
        chunks.append(part[0])
    chunks.append(lines.expect(r"(?:[a-fA-F0-9]{2}:)*[a-fA-F0-9]{2}")[0])
    exponent = lines.expect(rf"Exponent \({NUMBER} bytes\)\s*:\s*(.+)")
    result = PublicKey(
        key_type=kind[1],
        role=kind[2],
        public_key_algorithm=algorithm,
        modulus="".join(chunks),
        key_version=lines.expect(r"Key Version\s*:\s*(.+)")[1],
        product_name=lines.expect(r"Product Name\s*:\s*(.+)")[1],
    )
    if size[1]:
        result["modulus_bytes"] = int(size[1])
    if exponent[1]:
        result["exponent_bytes"] = int(exponent[1])
    if has_value(exponent[2]):
        result["exponent"] = exponent[2]
    return result


@register(OS.CISCO_IOSXE, "show software authenticity keys")
class ShowSoftwareAuthenticityKeysParser(
    BaseParser[
        ShowSoftwareAuthenticityKeysResult,
        "ShowSoftwareAuthenticityKeysResultWithNulls",
    ]
):
    """Parse show software authenticity keys."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowSoftwareAuthenticityKeysResult:
        """Read show software authenticity keys output."""
        lines = Lines(command_body(output, "show software authenticity keys"))
        keys: dict[str, PublicKey] = {}
        while lines.rows:
            row = lines.expect(r"Public Key #(\d+) Information")
            add(keys, row[1], _key(lines), row[0])
        if not keys:
            raise ValueError("Missing public keys")
        return {"keys": keys}
