"""Parse IOS and IOS-XE show cts pacs output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_pacs import ShowCtsPacsResultWithNulls


AuthorityId = Annotated[str, SchemaDoc("PAC authority identifier (AID).")]
RequestId = Annotated[str, SchemaDoc("Provisioning job request ID.")]


class Job(TypedDict):
    """Provisioning endpoint as printed after Reqid."""

    address: int
    port: int


class Pac(TypedDict):
    """Credential information and refresh status."""

    pac_type: NotRequired[str]
    i_id: NotRequired[str]
    a_id_info: NotRequired[str]
    credential_lifetime: NotRequired[str]
    pac_opaque: NotRequired[str]
    refresh_timer: NotRequired[str]
    refresh_delayed_seconds: NotRequired[int]
    refresh_delay_reason: NotRequired[str]
    refresh_timer_state: NotRequired[str]
    provisioning_jobs: NotRequired[dict[RequestId, Job]]


class ShowCtsPacsResult(TypedDict):
    """PACs in the key store by authority ID."""

    pacs: dict[AuthorityId, Pac]


def _read_pac(lines: Lines, aid: str) -> Pac:
    pac = Pac()
    if lines.take("PAC-Info:"):
        _info(lines, aid, pac)
    if opaque := lines.take(r"PAC-Opaque: ([\da-fA-F]+)"):
        chunks = [opaque[1]]
        while chunk := lines.take(r"[\da-fA-F]+"):
            chunks.append(chunk[0])
        pac["pac_opaque"] = "".join(chunks)
    _refresh(lines, pac)
    if not pac:
        raise ValueError(f"Missing PAC data for AID: {aid}, got: {lines.next_line}")
    return pac


def _info(lines: Lines, aid: str, pac: Pac) -> None:
    pac["pac_type"] = lines.expect("PAC-type = (.+)")[1]
    inner = lines.expect(r"AID: (\S+)")
    if inner[1] != aid:
        raise ValueError(f"Inconsistent PAC authority: {inner[0]}")
    if identity := lines.value(r"I-ID: (.+)"):
        pac["i_id"] = identity
    if info := lines.value("A-ID-Info: (.+)"):
        pac["a_id_info"] = info
    if lifetime := lines.value("Credential Lifetime: (.+)"):
        # Some IOS captures have a damaged year split across two lines.
        if lifetime.endswith(")") and (tail := lines.take(r"\w\^\w+")):
            lifetime += "\n" + tail[0]
        pac["credential_lifetime"] = lifetime


def _refresh(lines: Lines, pac: Pac) -> None:
    if timer := lines.value("Refresh timer is set for (.+)"):
        pac["refresh_timer"] = timer
    if delay := lines.take(r"Refresh delayed for (\d+) seconds (.+)\."):
        pac["refresh_delayed_seconds"] = int(delay[1])
        pac["refresh_delay_reason"] = delay[2]
    if state := lines.take("Refresh timer (.+), provisioning jobs in session:"):
        pac["refresh_timer_state"] = state[1]
        jobs: dict[str, Job] = {}
        while job := lines.take(r"Reqid=(\S+)\s+(-?\d+):(\d+)"):
            if job[1] in jobs:
                raise ValueError(f"Duplicate provisioning request: {job[0]}")
            jobs[job[1]] = Job(address=int(job[2]), port=int(job[3]))
        pac["provisioning_jobs"] = jobs


@register(OS.CISCO_IOS, "show cts pacs")
@register(OS.CISCO_IOSXE, "show cts pacs")
class ShowCtsPacsParser(BaseParser[ShowCtsPacsResult, "ShowCtsPacsResultWithNulls"]):
    """Parse show cts pacs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsPacsResult:
        """Read the CLI output."""
        lines = Lines(output)
        while lines.take(r"Load for five secs: .+"):
            lines.expect("Time source is .+, .+")
            lines.expect(r"-+ show (?:cts|sga-binos) pacs\s+-+")
        result = ShowCtsPacsResult(pacs={})
        if not lines.take(r"No PACs found in the key store\."):
            while True:
                aid = lines.expect(r"AID: (\S+)")
                if aid[1] in result["pacs"]:
                    raise ValueError(f"Duplicate PAC: {aid[0]}")
                result["pacs"][aid[1]] = _read_pac(lines, aid[1])
                if not lines.next_line:
                    break
        lines.finish()
        return result
