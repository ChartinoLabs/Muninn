"""Parser for 'show crypto pki certificates' command on IOS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ios.show_crypto_pki_certificates import (
        ShowCryptoPkiCertificatesResultWithNulls,
    )

AttributeName = Annotated[
    str, SchemaDoc("Distinguished name attribute, such as `cn` or `o`.")
]
TrustpointName = Annotated[str, SchemaDoc("First associated trustpoint name.")]
CertificateType = Annotated[str, SchemaDoc("Certificate type from the block heading.")]


class ValidityDate(TypedDict):
    """Schema for certificate validity dates."""

    start_date: str
    end_date: str


class CertificateEntry(TypedDict):
    """Schema for a single certificate entry."""

    status: NotRequired[str]
    serial_number: NotRequired[str]
    usage: NotRequired[str]
    issuer: NotRequired[dict[AttributeName, str]]
    subject: NotRequired[dict[AttributeName, str]]
    validity_date: NotRequired[ValidityDate]
    associated_trustpoints: str
    crl_distribution_points: NotRequired[str]
    storage: NotRequired[str]
    subject_name: NotRequired[str]
    subject_serial_number: NotRequired[str]
    fingerprint_md5: NotRequired[str]
    fingerprint_sha1: NotRequired[str]
    key_label: NotRequired[str]
    key_usage: NotRequired[str]


class ShowCryptoPkiCertificatesResult(TypedDict):
    """Schema for 'show crypto pki certificates' parsed output.

    Keyed by trustpoint name, then by certificate type
    (e.g. "CA Certificate", "Certificate").
    """

    trustpoints: dict[TrustpointName, dict[CertificateType, CertificateEntry]]


# --- Regex patterns ---

# Certificate type header (e.g. "CA Certificate", "Certificate",
# "Router Certificate", "RA Certificate")
_CERT_TYPE_RE = re.compile(r"^((?:CA |RA |Router |Router Self-Signed )?Certificate)$")

# Status line
_STATUS_RE = re.compile(r"^Status:\s+(.+?)$")

# Serial number
_SERIAL_RE = re.compile(r"^Certificate Serial Number\s*(?:\(hex\))?\s*:\s*(.+?)$")

# Usage
_USAGE_RE = re.compile(r"^Certificate Usage:\s+(.+?)$")

# Issuer / Subject section header
_SECTION_RE = re.compile(r"^(Issuer|Subject)\s*:$")

# Associated Trustpoints line
_TRUSTPOINT_RE = re.compile(r"^Associated Trustpoints:\s+(.+?)$")

# CRL Distribution Points
_CRL_RE = re.compile(r"^CRL Distribution Points?\s*:\s+(.+?)$")

# Storage
_STORAGE_RE = re.compile(r"^Storage:\s+(.+?)$")

# Key label
_KEY_LABEL_RE = re.compile(r"^Key Label:\s+(.+?)$")

# Key usage
_KEY_USAGE_RE = re.compile(r"^Key Usage:\s+(.+?)$")

# Fingerprint MD5
_FP_MD5_RE = re.compile(r"^Fingerprint MD5:\s+(.+?)$")

# Fingerprint SHA1
_FP_SHA1_RE = re.compile(r"^Fingerprint SHA1:\s+(.+?)$")

# Validity Date section header
_VALIDITY_HEADER_RE = re.compile(r"^Validity Date\s*:$")

# start date / end date
_START_DATE_RE = re.compile(r"^start date:\s+(.+?)$")
_END_DATE_RE = re.compile(r"^end\s+date:\s+(.+?)$")

# Subject Name line (within Subject section)
_SUBJECT_NAME_RE = re.compile(r"^Name:\s+(.+?)$")

# DN attribute line (e.g. "cn=...", "o=...", "ou=...")
_DN_ATTR_RE = re.compile(r"^(\w+)=(.+?)$")

# Simple key-value patterns mapped to entry keys
_SIMPLE_FIELD_PATTERNS = [
    (_STATUS_RE, "status"),
    (_SERIAL_RE, "serial_number"),
    (_USAGE_RE, "usage"),
    (_TRUSTPOINT_RE, "associated_trustpoints"),
    (_CRL_RE, "crl_distribution_points"),
    (_STORAGE_RE, "storage"),
    (_KEY_LABEL_RE, "key_label"),
    (_KEY_USAGE_RE, "key_usage"),
    (_FP_MD5_RE, "fingerprint_md5"),
    (_FP_SHA1_RE, "fingerprint_sha1"),
]


def _split_certificate_blocks(output: str) -> list[list[str]]:
    """Split output into per-certificate blocks.

    Each block starts with a line matching "Certificate",
    "CA Certificate", etc.
    """
    blocks: list[list[str]] = []
    current: list[str] = []

    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        if _CERT_TYPE_RE.match(line):
            if current:
                blocks.append(current)
            current = [line]
        elif current:
            current.append(line)

    if current:
        blocks.append(current)

    return blocks


def _section_field(line: str, section: str, entry: dict, dates: dict[str, str]) -> None:
    if section == "validity" and (match := _START_DATE_RE.match(line)):
        dates["start_date"] = match[1]
    elif section == "validity" and (match := _END_DATE_RE.match(line)):
        dates["end_date"] = match[1]
    elif section == "subject" and (match := _SUBJECT_NAME_RE.match(line)):
        entry["subject_name"] = match[1]
    elif section == "subject" and line.startswith("Serial Number: "):
        entry["subject_serial_number"] = line.split(":", 1)[1].strip()
    elif section in {"issuer", "subject"} and (match := _DN_ATTR_RE.match(line)):
        entry[section][match[1]] = match[2]


def _parse_certificate_block(lines: list[str]) -> CertificateEntry | None:
    """Keep section context across unrelated console messages."""
    entry: dict = {}
    section = ""
    dates: dict[str, str] = {}
    for line in lines[1:]:
        if match := _SECTION_RE.match(line):
            section = match[1].lower()
            entry[section] = {}
        elif _VALIDITY_HEADER_RE.match(line):
            section = "validity"
        elif line == "CRL Distribution Points:":
            section = "crl"
        elif section == "crl" and line.startswith("http://"):
            entry["crl_distribution_points"] = line
            section = ""
        else:
            for pattern, key in _SIMPLE_FIELD_PATTERNS:
                if match := pattern.match(line):
                    entry[key] = match[1]
                    section = ""
                    break
            else:
                _section_field(line, section, entry, dates)
    if len(dates) == 2:
        entry["validity_date"] = dates
    if "associated_trustpoints" not in entry:
        return None
    return cast(CertificateEntry, entry)


def _extract_trustpoint(entry: CertificateEntry) -> str:
    """Extract trustpoint name from associated_trustpoints field.

    Returns the first trustpoint name (before any space or comma).
    """
    raw = entry.get("associated_trustpoints", "")
    return raw.split()[0].strip(",") if raw else ""


@register(OS.CISCO_IOSXE, r"show crypto pki certificates (?P<trustpoint>\S+)")
@register(OS.CISCO_IOSXE, "show crypto pki certificates")
@register(OS.CISCO_IOS, "show crypto pki certificates")
class ShowCryptoPkiCertificatesParser(
    BaseParser[
        "ShowCryptoPkiCertificatesResult", "ShowCryptoPkiCertificatesResultWithNulls"
    ],
):
    """Parser for 'show crypto pki certificates' on IOS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoPkiCertificatesResult:
        """Parse 'show crypto pki certificates' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed PKI certificate details keyed by trustpoint name,
            then by certificate type.

        Raises:
            ValueError: If no certificate entries found in output.
        """
        blocks = _split_certificate_blocks(output)
        trustpoints: dict[str, dict[str, CertificateEntry]] = {}

        for block_lines in blocks:
            entry = _parse_certificate_block(block_lines)
            if entry is not None and (name := _extract_trustpoint(entry)):
                certificates = trustpoints.setdefault(name, {})
                if certificates.setdefault(block_lines[0], entry) != entry:
                    msg = f"Two certificates of one type for {name}: {block_lines[0]}"
                    raise ValueError(msg)

        if not trustpoints:
            msg = "No PKI certificate entries found in output"
            raise ValueError(msg)

        return {"trustpoints": trustpoints}
