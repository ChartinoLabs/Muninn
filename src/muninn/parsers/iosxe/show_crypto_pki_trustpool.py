"""Parser for 'show crypto pki trustpool' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_pki_trustpool import (
        ShowCryptoPkiTrustpoolResultWithNulls,
    )


IssuerName = Annotated[
    str, SchemaDoc("Issuer distinguished name, one attribute per line.")
]
SerialNumber = Annotated[str, SchemaDoc("Certificate serial number in hex.")]
AttributeName = Annotated[
    str, SchemaDoc("Distinguished name attribute, such as cn or ou.")
]


class ValidityDate(TypedDict):
    """Certificate validity interval."""

    start_date: NotRequired[str]
    end_date: NotRequired[str]


class CertificateEntry(TypedDict):
    """Trustpool certificate with all values of repeated name attributes."""

    certificate_type: str
    status: NotRequired[str]
    usage: NotRequired[str]
    issuer: dict[AttributeName, list[str]]
    subject: dict[AttributeName, list[str]]
    crl_distribution_points: NotRequired[list[str]]
    validity_date: NotRequired[ValidityDate]
    associated_trustpoints: NotRequired[str]
    storage: NotRequired[str]
    trustpool: NotRequired[str]


class ShowCryptoPkiTrustpoolResult(TypedDict):
    """Certificates by issuer and serial number."""

    certificates: dict[IssuerName, dict[SerialNumber, CertificateEntry]]


def _name(lines: Lines) -> tuple[str, dict[str, list[str]]]:
    parts: list[str] = []
    attributes: dict[str, list[str]] = {}
    while attribute := lines.take(r"(\w+)=(.+)"):
        parts.append(attribute[0])
        attributes.setdefault(attribute[1], []).append(attribute[2])
    if not parts:
        raise ValueError(f"Expected distinguished name: {lines.next_line}")
    return "\n".join(parts), attributes


def _details(lines: Lines, entry: CertificateEntry) -> None:
    if lines.take("CRL Distribution Points:"):
        points = []
        while point := lines.take(r"\S+://\S+"):
            points.append(point[0])
        if not points:
            raise ValueError(f"Expected distribution point: {lines.next_line}")
        entry["crl_distribution_points"] = points
    if lines.take("Validity Date:"):
        if validity := _validity(lines):
            entry["validity_date"] = validity
    if trustpoints := lines.value(r"Associated Trustpoints:\s+(.+)"):
        entry["associated_trustpoints"] = trustpoints
    if storage := lines.value(r"Storage:\s+(.+)"):
        entry["storage"] = storage
    if pool := lines.value(r"Trustpool:\s+(.+)"):
        entry["trustpool"] = pool


def _validity(lines: Lines) -> ValidityDate:
    validity: ValidityDate = {}
    if start := lines.value(r"start\s+date:\s+(.+)"):
        validity["start_date"] = start
    if end := lines.value(r"end\s+date:\s+(.+)"):
        validity["end_date"] = end
    return validity


def _certificate(lines: Lines) -> tuple[str, str, CertificateEntry]:
    kind = lines.expect(r".+ Certificate")[0]
    status = lines.value(r"Status:\s+(.+)")
    serial = lines.expect(r"Certificate Serial Number \(hex\):\s+([0-9a-fA-F]+)")[1]
    usage = lines.value(r"Certificate Usage:\s+(.+)")
    lines.expect("Issuer:")
    issuer_name, issuer = _name(lines)
    lines.expect("Subject:")
    _, subject = _name(lines)
    entry = CertificateEntry(certificate_type=kind, issuer=issuer, subject=subject)
    if status:
        entry["status"] = status
    if usage:
        entry["usage"] = usage
    _details(lines, entry)
    return issuer_name, serial, entry


@register(OS.CISCO_IOSXE, "show crypto pki trustpool")
class ShowCryptoPkiTrustpoolParser(
    BaseParser[ShowCryptoPkiTrustpoolResult, "ShowCryptoPkiTrustpoolResultWithNulls"]
):
    """Parse 'show crypto pki trustpool' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoPkiTrustpoolResult:
        """Join deeper-indented name continuations before reading each CA block."""
        output = command_body(output, cls.command)
        output = re.sub(
            r"(?m)^    \w+=.+(?:\n     \S.*)+",
            lambda match: match[0].replace("\n     ", " "),
            output,
        )
        lines = Lines(output)
        certificates: dict[str, dict[str, CertificateEntry]] = {}
        while lines.next_line:
            issuer, serial, entry = _certificate(lines)
            by_serial = certificates.setdefault(issuer, {})
            if serial in by_serial:
                raise ValueError(
                    f"Duplicate Certificate Serial Number (hex): {serial} for {issuer}"
                )
            by_serial[serial] = entry
        if not certificates:
            raise ValueError("Missing trustpool certificates")
        return {"certificates": certificates}
