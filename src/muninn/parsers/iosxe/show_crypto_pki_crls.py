"""Parser for 'show crypto pki crls' on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_pki_crls import ShowCryptoPkiCrlsResultWithNulls


IssuerName = Annotated[str, SchemaDoc("CRL issuer distinguished name.")]


class CrlEntry(TypedDict):
    """One cached revocation list."""

    last_update: NotRequired[str]
    next_update: NotRequired[str]
    downloaded_at: NotRequired[str]
    distribution_point: NotRequired[str]
    der_size_bytes: NotRequired[int]
    stored_in: NotRequired[str]


class ShowCryptoPkiCrlsResult(TypedDict):
    """Revocation lists by issuer and reported cache sizes."""

    crls: dict[IssuerName, CrlEntry]
    parsed_crl_cache_current_size_bytes: NotRequired[int]
    parsed_crl_cache_maximum_size_bytes: NotRequired[int]


def _crl(lines: Lines) -> CrlEntry:
    entry: CrlEntry = {}
    if last := lines.value(r"LastUpdate:\s+(.+)"):
        entry["last_update"] = last
    if next_update := lines.value(r"NextUpdate:\s+(.+)"):
        entry["next_update"] = next_update
    if downloaded := lines.value(r"CRL downloaded at:\s+(.+)"):
        entry["downloaded_at"] = downloaded
    if lines.take("Retrieved from CRL Distribution Point:"):
        if point := lines.value(r"\*\*\s+(.+)"):
            entry["distribution_point"] = point
    if (size := lines.number(r"CRL DER is (.+) bytes")) is not None:
        entry["der_size_bytes"] = size
    if storage := lines.value(r"CRL is stored in (.+)"):
        entry["stored_in"] = storage
    if not entry:
        raise ValueError(f"Expected CRL details: {lines.next_line}")
    return entry


@register(OS.CISCO_IOSXE, "show crypto pki crls")
class ShowCryptoPkiCrlsParser(
    BaseParser[ShowCryptoPkiCrlsResult, "ShowCryptoPkiCrlsResultWithNulls"]
):
    """Parse 'show crypto pki crls' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoPkiCrlsResult:
        """Read the issuer blocks and the parsed CRL cache totals."""
        lines = Lines(command_body(output, cls.command))
        crls: dict[str, CrlEntry] = {}
        while lines.take("CRL Issuer Name:"):
            issuer = lines.expect(r"\w+=.+")[0]
            if issuer in crls:
                raise ValueError(f"Duplicate CRL issuer: {issuer}")
            crls[issuer] = _crl(lines)
        if not crls:
            raise ValueError(f"Expected CRL issuer: {lines.next_line}")
        result = ShowCryptoPkiCrlsResult(crls=crls)
        current = lines.number(r"Parsed CRL cache current size is (.+) bytes")
        maximum = lines.number(r"Parsed CRL cache maximum size is (.+) bytes")
        lines.finish()
        if current is not None:
            result["parsed_crl_cache_current_size_bytes"] = current
        if maximum is not None:
            result["parsed_crl_cache_maximum_size_bytes"] = maximum
        return result
