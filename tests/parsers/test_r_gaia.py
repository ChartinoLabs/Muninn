"""Gaia edge cases based on captured CLI output."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_FIXTURES = Path(__file__).parent / "checkpoint_gaia"
_COMMANDS = sorted(path.name.replace("_", " ") for path in _FIXTURES.iterdir())


def _capture(command: str, case: str = "001") -> str:
    folder = _FIXTURES / command.replace(" ", "_")
    return next(folder.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize("command", _COMMANDS)
def test_prompts(runtime: Muninn, command: str) -> None:
    """Ignore an echoed command and a final prompt at the boundaries only."""
    output = _capture(command)
    prompt = "[Expert@fw:0]#" if command == "fw stat" else "fw:0>"
    wrapped = f"{prompt} {command}\n{output}\n{prompt}".replace("\n", "\r\n")
    assert runtime.parse("gaia", command, wrapped) == runtime.parse(
        "gaia", command, output
    )
    with pytest.raises(ParseError):
        runtime.parse("gaia", command, output + "\n" + prompt + "\n" + output)
    with pytest.raises(ParseError, match="show unrelated"):
        runtime.parse("gaia", command, f"{prompt} show unrelated\n{output}")


@pytest.mark.parametrize("command", _COMMANDS)
def test_invalid_row(runtime: Muninn, command: str) -> None:
    """Reject an unreadable row after valid output and identify that row."""
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("gaia", command, _capture(command) + "\nbad row")


def test_unnamed_interface(runtime: Muninn) -> None:
    """Keep a partial reply without using the command argument as a key."""
    output = _capture("show interface eth0").split("Statistics:")[0]
    output = output.replace("state on", "state off").replace("link up", "link down")
    output = output.replace("mtu 1500", "instance 2\nmtu 1500")
    result = runtime.parse("checkpoint", "show interface eth1-01.100", output)
    assert set(result) == {"interface"}
    assert result["interface"]["state"] == "off"
    assert result["interface"]["instance"] == "2"
    assert result["interface"]["link_state"] == "link down"
    assert "statistics" not in result["interface"]
    with pytest.raises(ParserNotFoundError):
        runtime.parse("gaia", "show interface eth0|include", output)


def test_interface_statistics(runtime: Muninn) -> None:
    """Omit missing counters and reject malformed counters with the row."""
    command = "show interface eth0"
    output = _capture(command).replace("bytes:720", "bytes:N/A")
    output = output.replace("errors:0", "errors:not set").replace(" carrier:0", "")
    tx = runtime.parse("gaia", command, output)["interface"]["statistics"]["tx"]
    assert "bytes" not in tx
    assert "errors" not in tx and "carrier" not in tx
    assert tx["packets"] == 12
    with pytest.raises(ParseError, match="TX bytes:bad"):
        runtime.parse("gaia", command, output.replace("bytes:N/A", "bytes:bad"))
    with pytest.raises(ParseError, match="bytes:12"):
        runtime.parse("gaia", command, output.replace("packets:12", "bytes:12"))


def test_inherited_speed(runtime: Muninn) -> None:
    """Keep the parent independently of unavailable or padded values."""
    command = "show interfaces all"
    output = _capture(command, "002").replace("N/A (bond18)", "N/A   (bond18)")
    output = output.replace("speed 10G", "speed --G")
    instances = runtime.parse("gaia", command, output)["instances"]
    vlan = instances["2"]["bond18.51"]
    assert vlan["speed_interface"] == vlan["duplex_interface"] == "bond18"
    assert "speed" not in vlan and "duplex" not in vlan
    assert "speed" not in instances["0"]["eth1-01"]


def test_routes(runtime: Muninn) -> None:
    """Preserve parallel paths for a new route code and reject duplicates."""
    output = _capture("show route").replace("S ", "X ")
    row = output.splitlines()[5]
    extra = row.replace("10.10.10.1,", "10.10.10.2,")
    result = runtime.parse("gaia", "show route", output + "\n" + extra)
    paths = result["routes"]["0.0.0.0/0"]["X"]["eth1-02.122"]["via"]
    assert paths["10.10.10.1"]["comment"] == "default"
    assert paths["10.10.10.2"] == {"cost": 0, "age": 4238351}
    with pytest.raises(ParseError, match="duplicate"):
        runtime.parse("gaia", "show route", output + "\n" + row)


def test_route_values(runtime: Muninn) -> None:
    """Distinguish route metrics and comments from malformed rows."""
    command = "show route"
    output = _capture(command).replace("cost 0, age 4238351", "cost not set, age never")
    paths = runtime.parse("gaia", command, output)["routes"]["0.0.0.0/0"]["S"]
    assert paths["eth1-02.122"]["via"]["10.10.10.1"] == {
        "age": "never",
        "comment": "default",
    }
    for bad in (
        output.replace("\n\n", "\n       bad - row\n"),
        output.replace(" " * 34 + "default", " " * 10 + "bad - row"),
    ):
        with pytest.raises(ParseError, match="bad - row"):
            runtime.parse("gaia", command, bad)


def test_asset_states(runtime: Muninn) -> None:
    """Allow new supply states and require a yes or no for AC presence."""
    command = "show asset all"
    output = _capture(command, "002").replace("status: Up", "status: Fault")
    result = runtime.parse(
        "gaia", command, output.replace("Present: No", "Present: Yes")
    )
    assert result["power_supplies"]["2"]["status"] == "Fault"
    assert result["ac_present"] is True
    with pytest.raises(ParseError, match="AC Present: Maybe"):
        runtime.parse("gaia", command, output.replace("Present: No", "Present: Maybe"))


def test_unreported_measurements(runtime: Muninn) -> None:
    """Omit unreported amounts with printed units."""
    command = "show asset all"
    output = _capture(command, "002").replace("2399.860", "N/A").replace("1.00", "-")
    result = runtime.parse("gaia", command, output.replace("24576", "--"))
    assert "total_memory_mb" not in result and "cpu_frequency_mhz" not in result
    assert result["disks"]["1"] == {"model": "ST1000NM0033-9ZM173"}


def test_user_columns(runtime: Muninn) -> None:
    """Keep later columns aligned across empty cells and a full user name."""
    command = "show users"
    output = _capture(command).replace("admin            ", "abcdefghijklmnopq")
    for value in ("Admin", "/home/admin"):
        output = output.replace(value, " " * len(value))
    output = output.replace("102       ", "not set   ")
    users = runtime.parse("gaia", command, output)["users"]
    assert users["abcdefghijklmnopq"] == {
        "uid": 0,
        "gid": 0,
        "shell": "/etc/cli.sh",
        "privileges": "Access to Expert features",
    }
    assert "uid" not in users["monitor"]


@pytest.mark.parametrize("name", ["admin", "administrator.operations\n"])
def test_long_user(runtime: Muninn, name: str) -> None:
    """Preserve wrapped user names and real names wider than the column."""
    command = "show users"
    real = "Operations administrator on duty"
    output = _capture(command).replace("admin ", name + " ", 1)
    output = output.replace("/home/admin", " " * 11)
    user = runtime.parse("gaia", command, output.replace("Admin", real))["users"][
        name.strip()
    ]
    assert user["real_name"] == real
    assert "home_dir" not in user and user["shell"] == "/etc/cli.sh"
    assert user["privileges"] == "Access to Expert features"


def test_ntp_columns(runtime: Muninn) -> None:
    """Read full or wrapped hostnames and blank type and version cells."""
    command = "show ntp servers"
    output = _capture(command, "002")
    host = "123456789012345678901.net"
    output = output.replace("ntp2.checkpoint.com      ", host)
    output = output.replace("Secondary         4", "Secondary")
    output = output.replace("Primary", " " * 7)
    servers = runtime.parse("gaia", command, output)["servers"]
    assert servers[host] == {"type": "Secondary"}
    assert servers["ntp.checkpoint.com"] == {"version": 4}
    output = _capture(command, "002").replace(
        "ntp2.checkpoint.com", host + "\n" + " " * 19
    )
    output = output.replace("Secondary", " " * 9)
    assert runtime.parse("gaia", command, output)["servers"][host] == {"version": 4}


@pytest.mark.parametrize("name", ["firewall01", "example-firewall-01\n          "])
def test_firewall_name(runtime: Muninn, name: str) -> None:
    """Keep the policy separate when the host fills or wraps its column."""
    output = _capture("fw stat").replace("localhost ", name)
    assert (
        "Example-Policy"
        in runtime.parse("gaia", "fw stat", output)["hosts"][name.strip()]
    )


def test_unresolved_arp(runtime: Muninn) -> None:
    """Preserve an address without a MAC and reject a repeated binding."""
    command = "show arp dynamic all"
    output = _capture(command).replace("BC:30:5B:B5:76:DB", "-")
    assert runtime.parse("gaia", command, output)["entries"]["192.168.13.233"] == []
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("gaia", command, output + "\n" + output.splitlines()[3])


def test_dns_placeholder(runtime: Muninn) -> None:
    """Omit a multiword placeholder and keep both DNS servers."""
    output = _capture("show dns").replace("test.com", "not set")
    assert runtime.parse("gaia", "show dns", output) == {
        "dns_servers": ["1.1.1.1", "2.2.2.2"]
    }


@pytest.mark.parametrize(
    ("command", "row"), [("show dns", "Domain -"), ("show version", "OS build -")]
)
def test_duplicate_label(runtime: Muninn, command: str, row: str) -> None:
    """A placeholder still counts as a printed label."""
    with pytest.raises(ParseError, match=row):
        runtime.parse("gaia", command, _capture(command) + "\n" + row)
