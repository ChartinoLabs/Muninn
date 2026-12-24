"""Parse IOS-XE show cts environment-data output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_environment_data import (
        ShowCtsEnvironmentDataResultWithNulls,
    )


GroupTag = Annotated[str, SchemaDoc("Security group tag including the printed suffix.")]


class Server(TypedDict):
    """One member of the installed server list."""

    address: str
    port: int
    a_id: str
    status: NotRequired[str]
    auto_test: NotRequired[str]
    keywrap_enable: NotRequired[str]
    idle_time_minutes: NotRequired[int]
    deadtime_seconds: NotRequired[int]


class ServerList(TypedDict):
    """The same server can appear more than once in the installed list."""

    installed_list: str
    server_count: int
    servers: list[Server]


class ShowCtsEnvironmentDataResult(TypedDict):
    """TrustSec environment data, group names, and lifetime."""

    current_state: str
    last_status: NotRequired[str]
    local_device_sgt: NotRequired[str]
    server_list_info: NotRequired[ServerList]
    security_group_names: NotRequired[dict[GroupTag, str]]
    transport_type: NotRequired[str]
    environment_data_lifetime_seconds: NotRequired[int]
    last_update_time: NotRequired[str]
    expires_in: NotRequired[str]
    refreshes_in: NotRequired[str]
    cache_data_applied: NotRequired[str]
    state_machine: NotRequired[str]
    environment_data: NotRequired[str]
    retry_timer_seconds: NotRequired[int]
    retry_timer: NotRequired[str]


def _servers(lines: Lines) -> ServerList:
    header = lines.expect(r"Installed list: (\S+), (\d+) server\(s\):")
    result = ServerList(
        installed_list=header[1], server_count=int(header[2]), servers=[]
    )
    while row := lines.take(rf"\*Server: ({IPV4_ADDRESS}), port (\d+), A-ID (\S+)"):
        server = Server(address=row[1], port=int(row[2]), a_id=row[3])
        if status := lines.value(r"Status = (.+)"):
            server["status"] = status
        if lines.next_line.startswith("auto-test"):
            row_text = lines.comma_list(lines.expect(".+")[0])
            settings = re.fullmatch(
                r"auto-test = (.+?), keywrap-enable = (.+?), "
                r"idle-time = (\d+) mins, deadtime = (\d+) secs",
                row_text,
            )
            if not settings:
                raise ValueError(f"Invalid server settings: {row_text}")
            server["auto_test"] = settings[1]
            server["keywrap_enable"] = settings[2]
            server["idle_time_minutes"] = int(settings[3])
            server["deadtime_seconds"] = int(settings[4])
        result["servers"].append(server)
    return result


def _timers(lines: Lines, result: ShowCtsEnvironmentDataResult) -> None:
    if transport := lines.value(r"Transport type = (.+)"):
        result["transport_type"] = transport
    if lifetime := lines.take(r"Environment Data Lifetime = (\d+) secs"):
        result["environment_data_lifetime_seconds"] = int(lifetime[1])
    if update := lines.value(r"Last update time = (.+)"):
        result["last_update_time"] = update
    duration = r"\s+(\d+:\d+:\d+:\d+) \(dd:hr:mm:sec\)"
    if expires := lines.take("Env-data expires in" + duration):
        result["expires_in"] = expires[1]
    if refresh := lines.take("Env-data refreshes in" + duration):
        result["refreshes_in"] = refresh[1]
    if cache := lines.value(r"Cache data applied\s+= (.+)"):
        result["cache_data_applied"] = cache
    if state := lines.value("State Machine is (.+)"):
        result["state_machine"] = state
    if retry := lines.take(r"Retry_timer \((\d+) secs\) is (.+)"):
        result["retry_timer_seconds"] = int(retry[1])
        result["retry_timer"] = retry[2]


@register(OS.CISCO_IOSXE, "show cts environment-data")
class ShowCtsEnvironmentDataParser(
    BaseParser[ShowCtsEnvironmentDataResult, "ShowCtsEnvironmentDataResultWithNulls"]
):
    """Parse show cts environment-data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsEnvironmentDataResult:
        """Read the CLI output."""
        lines = Lines(output)
        lines.expect("CTS Environment Data")
        lines.expect("=+")
        result = ShowCtsEnvironmentDataResult(
            current_state=lines.expect("Current state = (.+)")[1]
        )
        if status := lines.value("Last status = (.+)"):
            result["last_status"] = status
        if lines.take("Local Device SGT:") and (tag := lines.value("SGT tag = (.+)")):
            result["local_device_sgt"] = tag
        if lines.take("Server List Info:") and lines.next_line.startswith(
            "Installed list:"
        ):
            result["server_list_info"] = _servers(lines)
        if lines.take("Security Group Name Table:"):
            names: dict[str, str] = {}
            while group := lines.take(r"(\d+-\d+):(.+)"):
                if group[1] in names:
                    raise ValueError(f"Duplicate security group: {group[0]}")
                names[group[1]] = group[2]
            result["security_group_names"] = names
        if data := lines.take("Environment data is (.+)"):
            result["environment_data"] = data[1]
        _timers(lines, result)
        lines.finish()
        return result
