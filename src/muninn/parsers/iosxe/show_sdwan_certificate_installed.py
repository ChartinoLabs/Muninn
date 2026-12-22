"""Parser for 'show sdwan certificate installed' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_certificate_installed import (
        ShowSdwanCertificateInstalledResultWithNulls,
    )


class ShowSdwanCertificateInstalledResult(TypedDict):
    """Schema for 'show sdwan certificate installed' parsed output.

    The identity and validity of the installed device certificate. The public
    key modulus and the signature are not kept.
    """

    version: NotRequired[int]
    serial_number: NotRequired[str]
    signature_algorithm: NotRequired[str]
    issuer: NotRequired[str]
    not_before: NotRequired[str]
    not_after: NotRequired[str]
    subject: NotRequired[str]
    public_key_algorithm: NotRequired[str]
    public_key_bits: NotRequired[int]
    key_usage: NotRequired[list[str]]
    extended_key_usage: NotRequired[list[str]]


_FIELD_RE = re.compile(r"^\s*(?P<key>[A-Za-z][A-Za-z ]*?)\s*:\s*(?P<value>.*?)\s*$")
_SERIAL_RE = re.compile(r"^\s*(?P<serial>[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2})+)\s*$")
_BITS_RE = re.compile(r"Public-Key: \((\d+) bit\)")


def _list(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


@register(OS.CISCO_IOSXE, "show sdwan certificate installed")
class ShowSdwanCertificateInstalledParser(
    BaseParser[
        ShowSdwanCertificateInstalledResult,
        "ShowSdwanCertificateInstalledResultWithNulls",
    ]
):
    """Parser for 'show sdwan certificate installed' command.

    Example output:
        Installed device certificates
        Certificate:
            Data:
                Version: 3 (0x2)
                Serial Number:
                    e3:d3:a5:f1:44:91:f0:b6
                Issuer: C = US, O = example, CN = example-root
                Validity
                    Not Before: Dec 21 03:26:28 2026 GMT
                    Not After : Dec 20 03:26:28 2028 GMT
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SDWAN, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSdwanCertificateInstalledResult:  # noqa: C901
        """Parse 'show sdwan certificate installed' output."""
        result = ShowSdwanCertificateInstalledResult()
        pending = ""
        for line in output.splitlines():
            if pending == "serial" and (match := _SERIAL_RE.match(line)):
                result["serial_number"] = match["serial"]
                pending = ""
                continue
            if not line.strip():
                continue
            if pending in {"key_usage", "extended_key_usage"} and ":" not in line:
                if line.strip() in {"-", "--", "N/A"}:
                    pending = ""
                    continue
                values = _list(line)
                if pending == "key_usage":
                    result["key_usage"] = values
                else:
                    result["extended_key_usage"] = values
                pending = ""
                continue
            pending = ""
            if match := _BITS_RE.search(line):
                result["public_key_bits"] = int(match[1])
                continue
            stripped = line.strip()
            if stripped.startswith("X509v3 Key Usage"):
                pending = "key_usage"
                continue
            if stripped.startswith("X509v3 Extended Key Usage"):
                pending = "extended_key_usage"
                continue
            match = _FIELD_RE.match(line)
            if not match:
                continue
            key, value = match["key"], match["value"]
            if value in {"-", "--", "N/A"}:
                continue
            if key == "Serial Number":
                if value:  # a short serial on the same line: "17 (0x11)"
                    result["serial_number"] = value
                else:
                    pending = "serial"
            elif not value:
                continue
            elif key == "Version" and (version := re.match(r"(\d+)", value)):
                result["version"] = int(version[1])
            elif key == "Signature Algorithm" and "signature_algorithm" not in result:
                result["signature_algorithm"] = value
            elif key == "Issuer":
                result["issuer"] = value
            elif key == "Not Before":
                result["not_before"] = value
            elif key == "Not After":
                result["not_after"] = value
            elif key == "Subject":
                result["subject"] = value
            elif key == "Public Key Algorithm":
                result["public_key_algorithm"] = value
        if "serial_number" not in result and "subject" not in result:
            msg = "No installed certificate parsed"
            raise ValueError(msg)
        return result
