"""Edge cases for IOS-XE SD-WAN records."""

from pathlib import Path

import pytest

from muninn import OS, Muninn, ParseError, ParserNotFoundError


def _capture(command: str) -> str:
    directory = "show_sdwan_" + command.replace(" ", "_")
    return next(
        (Path(__file__).parent / "iosxe" / directory).glob("001_*/input.txt")
    ).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "omp peers detail",
        "omp tloc-paths",
        "ipsec inbound-connections",
        "ipsec outbound-connections",
        "ipsec local-sa 10.111.0.9",
        "tunnel sla",
        "tunnel statistics bfd",
        "control connection-history",
        "bfd history",
        "app-route sla-class",
        "policy from-vsmart",
        "reboot history",
        "app-fwd cflowd statistics",
    ],
)
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """Identify unexpected rows even after successfully reading other data."""
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse(
            OS.CISCO_IOSXE, "show sdwan " + command, _capture(command) + "\nbad row"
        )


def test_down_peer(runtime: Muninn) -> None:
    """Preserve a short down record with no uptime or statistics."""
    output = _capture("omp peers detail").split("version :", 1)[0]
    output = output.replace("state : up", "state : down")
    result = runtime.parse(OS.CISCO_IOSXE, "show sdwan omp peers detail", output)
    peer = result["tenants"]["0"]["1.1.1.4"]
    assert peer["state"] == "down"
    assert "uptime" not in peer
    assert "region_id" not in peer


def test_tunnel_ports(runtime: Muninn) -> None:
    """Use ports to distinguish tunnels, and reject an exact duplicate."""
    command = "show sdwan tunnel statistics bfd"
    row = "tunnel stats "
    block = row + _capture("tunnel statistics bfd").split(row, 2)[1]
    result = runtime.parse(
        OS.CISCO_IOSXE, command, block + block.replace("12346 12346", "12346 12366")
    )
    assert set(result["tunnels"]["150.0.5.1"]["150.0.0.1"]["ipsec"]["12346"]) == {
        "12346",
        "12366",
    }
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse(OS.CISCO_IOSXE, command, block + block)


@pytest.mark.parametrize(
    ("selector", "index"), [("name aarSla", "1"), ("index 0", "0")]
)
def test_sla_selection(runtime: Muninn, selector: str, index: str) -> None:
    """Each filter uses the same class layout as the full output."""
    header = "tunnel sla-class "
    block = header + _capture("tunnel sla").split(header)[int(index) + 1]
    result = runtime.parse(OS.CISCO_IOSXE, "show sdwan tunnel sla " + selector, block)
    assert list(result["sla_classes"]) == [index]


def test_policy_scope(runtime: Muninn) -> None:
    """A match row at the wrong indentation cannot become an action."""
    output = _capture("policy from-vsmart").replace(
        "    dscp      24", "   dscp      24"
    )
    with pytest.raises(ParseError, match="dscp 24"):
        runtime.parse(OS.CISCO_IOSXE, "show sdwan policy from-vsmart", output)


def test_released_table(runtime: Muninn) -> None:
    """The literal table command still tolerates surrounding text."""
    command = "show sdwan tunnel statistics table"
    output = _capture("tunnel statistics table")
    assert runtime.parse(OS.CISCO_IOSXE, command, output + "\nedge#") == runtime.parse(
        OS.CISCO_IOSXE, command, output
    )


@pytest.mark.parametrize(
    "command",
    [
        "tunnel statistics extra",
        "ipsec local-sa detail",
        "tunnel remote-system-ip all sla",
    ],
)
def test_unsupported_arguments(runtime: Muninn, command: str) -> None:
    """Reject unsupported selectors and non-address arguments."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse(
            OS.CISCO_IOSXE, "show sdwan " + command, _capture("tunnel statistics")
        )


@pytest.mark.parametrize("command", ["bfd history", "policy from-vsmart"])
def test_prompts(runtime: Muninn, command: str) -> None:
    """Preserve tables and policy indentation between prompts."""
    output = _capture(command)
    cli = "show sdwan " + command
    wrapped = f"edge>{cli}\n{output}\nedge>".replace("\n", "\r\n")
    assert runtime.parse(OS.CISCO_IOSXE, cli, wrapped) == runtime.parse(
        OS.CISCO_IOSXE, cli, output
    )


def test_peer_tenants(runtime: Muninn) -> None:
    """Keep the same peer in separate tenants."""
    output = _capture("omp peers detail").replace("1.1.1.5", "1.1.1.4")
    output = output.replace("tenant-id : 0", "tenant-id : 7", 1)
    tenants = runtime.parse(OS.CISCO_IOSXE, "show sdwan omp peers detail", output)[
        "tenants"
    ]
    assert tenants["7"]["1.1.1.4"]["site_id"] != tenants["0"]["1.1.1.4"]["site_id"]


def test_bfd_sparse_row(runtime: Muninn) -> None:
    """Omit a missing site ID and trailing DEL flag."""
    lines = _capture("bfd history").splitlines()[:4]
    lines[-1] = (
        lines[-1].replace(" 3 ", " - ").replace("down", "pending").rsplit(None, 1)[0]
    )
    event = runtime.parse(OS.CISCO_IOSXE, "show sdwan bfd history", "\n".join(lines))[
        "history"
    ][0]
    assert event["state"] == "pending" and event["tx_pkts"] == 0
    assert "site_id" not in event and "del_flag" not in event


def test_control_without_legend(runtime: Muninn) -> None:
    """Allow missing control fields and a wrapped organization name."""
    lines = _capture("control connection-history").splitlines()[36:42]
    lines[-2] = (
        lines[-2]
        .replace("NOERR      0", "-          not set")
        .replace("2022-", "West Coast\n2022-")
    )
    lines[-1] = (
        lines[-1].replace("NOERR", "     ").rsplit(None, 1)[0] + "     East Coast"
    )
    result = runtime.parse(
        OS.CISCO_IOSXE, "show sdwan control connection-history", "\n".join(lines)
    )
    first, second = result["history"]
    assert "error_legend" not in result and "downtime" not in second
    assert "remote_error" not in first and "repeat_count" not in first
    assert second["organization"] == "East Coast" and second["repeat_count"] == 2
    assert "remote_error" not in second
    assert first["organization"] == "West Coast"
    assert first["downtime"] == "2022-01-19T06:18:57+0000"


def test_ipsec_blank_columns(runtime: Muninn) -> None:
    """Keep encryption in its column between blank fields."""
    command = "ipsec outbound-connections"
    output = (
        _capture(command).replace("*****b384", " " * 9).replace("           8\n", "\n")
    )
    data = runtime.parse(OS.CISCO_IOSXE, "show sdwan " + command, output)
    entry = data["connections"]["10.106.8.2"]["10.106.2.2"]["12346"]["12366"]
    assert "key_hash" not in entry and "tc_spis" not in entry
    assert entry["negotiated_encryption_algorithm"] == "AES-GCM-256"


@pytest.mark.parametrize(
    "name, gap", [("a" * 22, ""), ("b" * 35, "\n"), ("c" * 35, " ")]
)
def test_sla_name_width(runtime: Muninn, name: str, gap: str) -> None:
    """Separate full-width and wrapped names from the loss threshold."""
    command = "app-route sla-class"
    output = _capture(command).replace("aarSla                ", name + gap)
    data = runtime.parse(OS.CISCO_IOSXE, "show sdwan " + command, output)
    entry = data["sla_classes"]["1"]
    assert entry["name"] == name and entry["loss"] == 3


def test_app_probe_blank(runtime: Muninn) -> None:
    """Keep fallback selection when the probe class is blank."""
    command = "app-route sla-class"
    output = _capture(command).replace("None", "    ")
    entry = runtime.parse(OS.CISCO_IOSXE, "show sdwan " + command, output)[
        "sla_classes"
    ]["1"]
    assert "app_probe_class" not in entry and entry["fallback_best_tunnel"] == "Latency"


def test_tunnel_sla_columns(runtime: Muninn) -> None:
    """Retain wrapped class lists and the positions of sparse measurements."""
    output = (
        _capture("tunnel sla")
        .replace("0,1    ", "0, 1   ")
        .replace("__, aarSla  None", "__,\n aarSla")
        .replace("0     0        1", "      0        1", 1)
    )
    data = runtime.parse(OS.CISCO_IOSXE, "show sdwan tunnel sla", output)
    entry = data["sla_classes"]["0"]["tunnels"]["150.0.5.1"]["150.0.0.1"]["ipsec"][
        "12346"
    ]["12346"]
    assert "mean_loss" not in entry and entry["mean_jitter"] == 1
    assert entry["sla_class_index"] == [0, 1]
    assert entry["sla_class_name"] == ["__all_tunnels__", "aarSla"]
    assert "fallback_sla_class_index" not in entry


def test_tunnel_sla_without_table(runtime: Muninn) -> None:
    """Allow a class with thresholds alone."""
    output = _capture("tunnel sla").split("FALLBACK", 1)[0]
    data = runtime.parse(OS.CISCO_IOSXE, "show sdwan tunnel sla", output)
    assert "tunnels" not in data["sla_classes"]["0"]


def test_remote_tunnel_identity(runtime: Muninn) -> None:
    """Keep the row number as data under the tunnel endpoints."""
    command = "tunnel remote-system-ip 23.0.0.23 sla"
    output = (
        _capture(command)
        .replace("tunnel-count 4", "tunnel-count -")
        .replace("__all_tunnels__, aarSla", "", 1)
    )
    data = runtime.parse(OS.CISCO_IOSXE, "show sdwan " + command, output)
    system = data["system_ips"]["23.0.0.23"]
    tunnel = system["tunnels"]["150.0.5.1"]["150.0.3.1"]["ipsec"]
    assert tunnel["number"] == 0 and "sla_class_name" not in tunnel
    assert "tunnel_count" not in system


def test_reboot_placeholder(runtime: Muninn) -> None:
    """Omit the unavailable reboot reason."""
    output = _capture("reboot history").replace("Initiated by user", "-", 1)
    data = runtime.parse(OS.CISCO_IOSXE, "show sdwan reboot history", output)
    assert "reboot_reason" not in data["history"][0]


def test_policy_placeholders(runtime: Muninn) -> None:
    """Omit missing policy values without dropping their sibling fields."""
    output = _capture("policy from-vsmart").replace("action accept", "action -", 1)
    output = output.replace("transport transport_udp", "transport -").replace(
        "\n vpn 10\n", "\n vpn -\n vpn 10\n"
    )
    data = runtime.parse(OS.CISCO_IOSXE, "show sdwan policy from-vsmart", output)
    policy = data["data_policies"]["_vpn_list_Site7-Data-Policy"]
    assert (
        "disposition" not in policy["vpn_lists"]["vpn_11"]["sequences"]["1"]["action"]
    )
    template = data["cflowd_templates"]["cflowd-test"]
    assert "transport" not in template["collectors"]["10"]["10.0.0.1"]["1024"]
    assert data["lists"]["vpn_lists"]["vpn_10"] == [10]
