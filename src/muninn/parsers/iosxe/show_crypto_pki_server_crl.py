"""Parser for 'show crypto pki server <server> crl' on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_pki_server_crl import (
        ShowCryptoPkiServerCrlResultWithNulls,
    )


SerialNumber = Annotated[str, SchemaDoc("Revoked certificate serial number in hex.")]


class RevokedCertificate(TypedDict):
    """Revocation information for one certificate."""

    revocation_date: NotRequired[str]


class ShowCryptoPkiServerCrlResult(TypedDict):
    """Certificate revocation list for one certificate server."""

    issuer: str
    this_update: NotRequired[str]
    next_update: NotRequired[str]
    number_of_crl_entries: NotRequired[int]
    crl_size_bytes: NotRequired[int]
    entries: NotRequired[dict[SerialNumber, RevokedCertificate]]


def _entries(lines: Lines) -> dict[str, RevokedCertificate]:
    entries: dict[str, RevokedCertificate] = {}
    while lines.next_line:
        serial = lines.expect(r"Serial Number \(hex\):\s+([0-9a-fA-F]+)")
        if serial[1] in entries:
            raise ValueError(f"Duplicate serial number: {serial[0]}")
        entry: RevokedCertificate = {}
        if date := lines.value(r"Revocation Date:\s+(.+)"):
            entry["revocation_date"] = date
        entries[serial[1]] = entry
    return entries


@register(
    OS.CISCO_IOSXE,
    r"show crypto pki server (?P<server>[^\s|]+) crl",
    doc_template="show crypto pki server <server> crl",
)
class ShowCryptoPkiServerCrlParser(
    BaseParser[ShowCryptoPkiServerCrlResult, "ShowCryptoPkiServerCrlResultWithNulls"]
):
    """Parse 'show crypto pki server <server> crl' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoPkiServerCrlResult:
        """Preserve hexadecimal serial numbers, including leading zeros."""
        lines = Lines(command_body(output, r"show crypto pki server \S+ crl"))
        lines.expect("Certificate Revocation List:")
        result = ShowCryptoPkiServerCrlResult(issuer=lines.expect(r"Issuer:\s+(.+)")[1])
        if this_update := lines.value(r"This Update:\s+(.+)"):
            result["this_update"] = this_update
        if next_update := lines.value(r"Next Update:\s+(.+)"):
            result["next_update"] = next_update
        count = lines.number(r"Number of CRL entries:\s+(.+)")
        if count is not None:
            result["number_of_crl_entries"] = count
        if (size := lines.number(r"CRL size:\s+(.+) bytes")) is not None:
            result["crl_size_bytes"] = size
        entries = _entries(lines)
        if count is not None and len(entries) != count:
            raise ValueError("Number of CRL entries does not match the serial numbers")
        if entries or count == 0:
            result["entries"] = entries
        return result
