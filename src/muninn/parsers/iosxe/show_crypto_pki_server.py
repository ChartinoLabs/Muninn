"""Parser for 'show crypto pki server' on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._security import Lines, counters, is_unset
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_pki_server import (
        ShowCryptoPkiServerResultWithNulls,
    )


ServerName = Annotated[str, SchemaDoc("Certificate server name.")]


class ServerEntry(TypedDict):
    """Certificate server configuration, issuance, and rollover details."""

    status: NotRequired[str]
    state: NotRequired[str]
    configuration: NotRequired[str]
    issuer_name: NotRequired[str]
    ca_cert_fingerprint: NotRequired[str]
    mode: NotRequired[str]
    ra_cert_fingerprint: NotRequired[str]
    granting_mode: NotRequired[str]
    last_certificate_issued_serial_number: NotRequired[str]
    ca_certificate_expiration_timer: NotRequired[str]
    crl_next_update_timer: NotRequired[str]
    current_primary_storage_dir: NotRequired[str]
    current_crl_storage_dir: NotRequired[str]
    database_level: NotRequired[str]
    auto_rollover: NotRequired[str]
    overlap_period_days: NotRequired[int]
    autorollover_timer: NotRequired[str]


class ShowCryptoPkiServerResult(TypedDict):
    """Certificate servers by name."""

    servers: dict[ServerName, ServerEntry]


_FIELDS = (
    (r"Status:\s+(.+)", "status"),
    (r"State:\s+(.+)", "state"),
    (r"Server's configuration is\s+(.+)", "configuration"),
    (r"Issuer name:\s+(.+)", "issuer_name"),
    (r"CA cert fingerprint:\s+(.+)", "ca_cert_fingerprint"),
    (r"Server configured in (.+) mode", "mode"),
    (r"RA cert fingerprint:\s+(.+)", "ra_cert_fingerprint"),
    (r"Granting mode is:\s+(.+)", "granting_mode"),
    (
        r"Last certificate issued serial number \(hex\):\s+(\S+)",
        "last_certificate_issued_serial_number",
    ),
    (r"CA certificate expiration timer:\s+(.+)", "ca_certificate_expiration_timer"),
    (r"CRL NextUpdate timer:\s+(.+)", "crl_next_update_timer"),
    (r"Current primary storage dir:\s+(.+)", "current_primary_storage_dir"),
    (r"Current storage dir for \.crl files:\s+(.+)", "current_crl_storage_dir"),
    (r"Database Level:\s+(.+)", "database_level"),
)


def _server(lines: Lines) -> ServerEntry:
    fields: dict[str, object] = {}
    for pattern, field in _FIELDS:
        if value := lines.value(pattern):
            fields[field] = value
    if match := lines.take(r"Auto-Rollover (.+), overlap period (.+) days?"):
        if not is_unset(match[1]):
            fields["auto_rollover"] = match[1]
        fields.update(counters(match[0], overlap_period_days=match[2]))
    if timer := lines.value(r"Autorollover timer:\s+(.+)"):
        fields["autorollover_timer"] = timer
    return cast(ServerEntry, fields)


@register(OS.CISCO_IOSXE, "show crypto pki server")
class ShowCryptoPkiServerParser(
    BaseParser[ShowCryptoPkiServerResult, "ShowCryptoPkiServerResultWithNulls"]
):
    """Parse 'show crypto pki server' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoPkiServerResult:
        """Read each server independently, including partial RA configurations."""
        lines = Lines(command_body(output, cls.command))
        servers: dict[str, ServerEntry] = {}
        while lines.next_line:
            header = lines.expect(r"Certificate Server (.+):")
            if header[1] in servers:
                raise ValueError(f"Duplicate server: {header[0]}")
            entry = _server(lines)
            if not entry:
                raise ValueError(
                    f"Missing server details: {lines.next_line or header[0]}"
                )
            servers[header[1]] = entry
        if not servers:
            raise ValueError("Missing certificate server")
        return {"servers": servers}
