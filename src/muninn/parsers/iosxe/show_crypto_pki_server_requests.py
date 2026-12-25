"""Parser for 'show crypto pki server <server> requests' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._security import CELL, Lines, is_unset
from muninn.patterns import SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_crypto_pki_server_requests import (
        ShowCryptoPkiServerRequestsResultWithNulls,
    )


RequestType = Annotated[str, SchemaDoc("Certificate request type, such as RA.")]
RequestId = Annotated[str, SchemaDoc("Enrollment request ID within the request type.")]


class RequestEntry(TypedDict):
    """One enrollment request."""

    state: NotRequired[str]
    fingerprint: NotRequired[str]
    subject_name: NotRequired[str]


class ShowCryptoPkiServerRequestsResult(TypedDict):
    """Enrollment requests grouped by certificate type and request ID."""

    requests: dict[RequestType, dict[RequestId, RequestEntry]]


_HEADING = r"(.+?) certificates? requests:"


def _request(line: str, header: str) -> tuple[str, RequestEntry]:
    # A blank column leaves the next token under the following heading.
    boundary = header.index("Fingerprint")
    if re.match(r"[0-9a-fA-F]{32}(?:\s|$)", line[boundary:]):
        # The state can fill its entire column without a separator.
        line = line[:boundary] + " " + line[boundary:]
    tokens = CELL.finditer(line)
    request_id = next(tokens)[0]
    if not request_id.isdecimal():
        raise ValueError(f"Invalid request: {line}")
    entry: RequestEntry = {}
    token = next(tokens, None)
    if token and token.start() < boundary:
        if not is_unset(token[0]):
            entry["state"] = token[0]
        token = next(tokens, None)
    if token and token.start() < header.index("SubjectName"):
        if not is_unset(token[0]):
            if not re.fullmatch(r"[a-fA-F0-9]+", token[0]):
                raise ValueError(f"Invalid fingerprint: {line}")
            entry["fingerprint"] = token[0]
        token = next(tokens, None)
    if token and not is_unset(subject := line[token.start() :]):
        entry["subject_name"] = subject
    return request_id, entry


def _requests(lines: Lines) -> dict[str, RequestEntry]:
    header = lines.expect(r"ReqID\s+State\s+Fingerprint\s+SubjectName")[0]
    lines.expect(SEPARATOR_DASH)
    entries: dict[str, RequestEntry] = {}
    while lines.next_line and not re.fullmatch(_HEADING, lines.next_line):
        row = lines.rows.popleft()
        request_id, entry = _request(row, header)
        if subject := entry.get("subject_name"):
            while subject.endswith(",") and (part := lines.take(r"\w+=.+")):
                subject += part[0]
            entry["subject_name"] = subject
        if request_id in entries:
            raise ValueError(f"Duplicate request: {row}")
        entries[request_id] = entry
    return entries


@register(
    OS.CISCO_IOSXE,
    r"show crypto pki server (?P<server>[^\s|]+) requests",
    doc_template="show crypto pki server <server> requests",
)
class ShowCryptoPkiServerRequestsParser(
    BaseParser[
        ShowCryptoPkiServerRequestsResult, "ShowCryptoPkiServerRequestsResultWithNulls"
    ]
):
    """Parse 'show crypto pki server <server> requests' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCryptoPkiServerRequestsResult:
        """Keep empty tables and scope repeated IDs to their request type."""
        lines = Lines(command_body(output, r"show crypto pki server \S+ requests"))
        lines.expect("Enrollment Request Database:")
        requests: dict[str, dict[str, RequestEntry]] = {}
        while lines.next_line:
            header = lines.expect(_HEADING)
            if header[1] in requests:
                raise ValueError(f"Duplicate request section: {header[0]}")
            requests[header[1]] = _requests(lines)
        if not any(requests.values()):
            raise ValueError("No enrollment requests found")
        return {"requests": requests}
