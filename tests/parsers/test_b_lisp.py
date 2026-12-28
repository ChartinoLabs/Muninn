"""Exercise IOS-XE LISP selectors against shared CLI captures."""

import json
from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "iosxe"
_REVERSE = "ethernet server reverse-address-resolution"
_LOCATOR = "locator-table default"
_SERVER = {
    "ethernet": "eid-table vrf red ethernet server name Shire",
    "ipv4": "eid-table vrf red ipv4 server detail",
    "ipv6": "instance-id 4100 ipv6 server detail",
}


def _case(source: str) -> Path:
    directory = _ROOT / ("show_lisp_" + source.replace(" ", "_"))
    number = "003" if source == "session" else "001"
    return next(directory.glob(f"{number}_*"))


@pytest.mark.parametrize(
    ("command", "source"),
    [
        ("all", "0"),
        ("all extranet ext1 instance-id 101", "extranet ext1 instance-id 101"),
        ("instance-id 4100 ethernet statistics", "instance-id 4100 ipv6 statistics"),
        ("vrf default session", "session"),
        ("remote-locator-set default-etrs", "remote-locator-set ipv4"),
        ("7 remote-locator-set default-etrs", "remote-locator-set ipv6"),
        *[
            (
                f"all instance-id * {_REVERSE}{suffix}",
                f"0 instance-id 1031 {_REVERSE}{suffix}",
            )
            for suffix in ("", " detail", " aabb.cc00.ca00")
        ],
        ("0 site 192.168.1.71", "site detail"),
        ("0 site 192.168.1.71 instance-id 4100", "site detail"),
        (f"{_LOCATOR} site 192.168.1.71 eid-table vrf red", "site detail"),
        (f"{_LOCATOR} site 192.168.1.71 instance-id 4100", "site name Shire"),
        (f"{_LOCATOR} site detail", "site detail"),
        ("locator-table core site 192.168.1.71 eid-table vrf east", "site detail"),
        ("eid-table vrf red ipv6 server detail", _SERVER["ipv6"]),
        (f"{_LOCATOR} instance-id 101 ethernet server detail", _SERVER["ethernet"]),
        *[
            (f"{scope} {family} server {selector}", _SERVER[family])
            for family, iid in (("ethernet", 101), ("ipv4", 4100), ("ipv6", 4100))
            for scope in ("eid-table vrf red", f"{_LOCATOR} instance-id {iid}")
            for selector in ("name Shire", "etr-address 11.11.11.11")
        ],
        *[
            (f"eid-table {table} {family} away{query}", source)
            for table, family, eid, length, source in (
                ("vrf blue", "ipv4", "10.2.0.0", 16, "eid-table vrf blue ipv4 away"),
                ("default", "ipv4", "195.168.0.0", 16, "instance-id 4100 ipv4 away"),
                ("vrf red", "ipv6", "2001::", 64, "instance-id 4099 ipv6 away"),
                ("default", "ipv6", "2001::", 64, "instance-id 4099 ipv6 away"),
            )
            for query in ("", f" {eid}", f" {eid}/{length}")
        ],
    ],
)
def test_shared_capture(runtime: Muninn, command: str, source: str) -> None:
    """Each selector must return the same data as the original command."""
    case = _case(source)
    result = runtime.parse(
        "iosxe", f"show lisp {command}", (case / "input.txt").read_text()
    )
    assert result == json.loads((case / "expected.json").read_text())


def test_missing_extranet(runtime: Muninn) -> None:
    """The complete all-router reply for a missing table has no policy rows."""
    output = (
        "================================================\n"
        "Output for router lisp 0\n"
        "================================================\n"
        "% Extranet table ext1 not found."
    )
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", "show lisp all extranet ext1 instance-id 1", output)


@pytest.mark.parametrize(
    "suffix",
    [
        "vrf vrf session",
        "vrf interface session",
        "vrf default-etrs session",
        "all extranet summary instance-id 1",
        "locator-table all site detail",
        "eid-table vrf red ipv4 server name detail",
        "eid-table vrf red ethernet server name any-mac",
        "eid-table vrf blue ipv4 away interface",
        "remote-locator-set summary",
        "instance-id 101 ethernet publisher address-resolution",
    ],
)
def test_reserved_arguments(runtime: Muninn, suffix: str) -> None:
    """Do not consume CLI selectors as names or addresses."""
    with pytest.raises(ParserNotFoundError):
        runtime.registry.get_parser_candidates("iosxe", f"show lisp {suffix}")


@pytest.mark.parametrize(
    ("source", "family"),
    [("instance-id 4099 ipv6 away", "ipv4"), ("eid-table vrf blue ipv4 away", "ipv6")],
)
def test_away_family(runtime: Muninn, source: str, family: str) -> None:
    """An EID lookup must match the selected address family."""
    output = (_case(source) / "input.txt").read_text().replace("(red)", "(blue)")
    eid = output.splitlines()[-1].split()[0]
    command = f"show lisp eid-table vrf blue {family} away {eid}"
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command, output)


def test_away_row(runtime: Muninn) -> None:
    """Keep unfamiliar producer names and reject an unreadable row."""
    command = "eid-table vrf blue ipv4 away"
    output = (_case(command) / "input.txt").read_text().replace("dyn-eid", "remote")
    result = runtime.parse("iosxe", f"show lisp {command}", output)
    prefixes = result["routers"]["0"]["102"]["blue"]["prefixes"]
    assert prefixes["10.2.0.0/16"]["producer"] == "remote"
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", f"show lisp {command}", output + "\nbroken row")


def test_down_session(runtime: Muninn) -> None:
    """Keep a down peer in a named VRF with no established sessions."""
    capture = _ROOT / "show_lisp_session/004_down/input.txt"
    output = capture.read_text().replace("VRF default", "VRF east")
    result = runtime.parse("iosxe", "show lisp vrf east session", output)
    table = result["vrfs"]["east"]
    assert table["established"] == 0
    assert table["peers"]["10.0.0.31:4342"]["state"] == "Down"
