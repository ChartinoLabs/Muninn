"""Exercise internal NX-OS command variants and malformed capture rows."""

from pathlib import Path
from typing import Any

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_NXOS = Path(__file__).parent / "nxos"


def _capture(directory: str) -> str:
    return next((_NXOS / directory).glob("001_*/input.txt")).read_text()


def _parse(directory: str, output: str) -> dict[str, Any]:
    command_file = _NXOS / directory / "command.txt"
    command = (
        command_file.read_text().strip()
        if command_file.exists()
        else directory.replace("_", " ")
    )
    return Muninn().parse("nxos", command, output)


@pytest.mark.parametrize(
    "directory",
    [
        "run_bash_sudo_docker_images",
        "run_bash_sudo_docker_ps",
        "show_hardware_internal_errors_all",
        "show_hsrp_internal_event-history_msgs",
        "show_ip_igmp_internal_host-proxy_sg-cache",
        "show_system_internal_flash",
        "show_system_internal_sysmgr_service_name_ospf",
        "show_vlan_internal_info",
        "slot_1_dpu_1_quoted_pdsctl_show_port_statistics",
    ],
)
def test_bad_row(directory: str) -> None:
    """A malformed row after valid data must fail with context."""
    output = _capture(directory).rstrip().removesuffix("A11-EK-64#")
    with pytest.raises(ParseError, match="broken row"):
        _parse(directory, output + "\nbroken row")


def test_inactive_peer() -> None:
    """Keep a down peer with no request time or bulk statistics."""
    text = _capture("slot_1_dpu_1_dpctl_hs_ha_peers_show")
    short = text.split("=== Bulk Sync Status")[0].replace(
        "UP         26", "DOWN       --"
    )
    command = "slot 2 dpu 3 dpctl hs ha peers show"
    data = Muninn().parse("nxos", command, short)
    peer = data["keepalives"]["peers"]["198.18.0.20"]
    assert peer["state"] == "DOWN"
    assert "last_req_sent" not in peer
    assert "bulk_sync" not in data


@pytest.mark.parametrize(
    "suffix", ["dpctl show flow --summary", "dpctl hs ha peers show"]
)
def test_unproven_forms(suffix: str) -> None:
    """Both duplicate captures echo the plain command."""
    text = _capture("slot_1_dpu_1_" + suffix.replace(" ", "_"))
    quoted = f'slot 1 dpu 1 quoted "{suffix}"'
    with pytest.raises(ParserNotFoundError):
        Muninn().parse("nxos", quoted, text.replace(text.splitlines()[0], quoted))


def test_repeated_flow() -> None:
    """Allow both handles in a session and reject a repeated handle."""
    text = _capture("slot_1_dpu_3_quoted_dpctl_show_flow")
    command = 'slot 1 dpu 3 quoted "dpctl show flow"'
    runtime = Muninn()
    assert len(runtime.parse("nxos", command, text)["sessions"]["8386792"]) == 2
    row = next(line for line in text.splitlines() if line.startswith("8386792"))
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("nxos", command, text.replace(row, row + "\n" + row))


def test_multicast_braces() -> None:
    """Reject a truncated nested forwarding response."""
    text = _capture("dchal_module_1_mroutepd_l3_show")
    with pytest.raises(ParseError, match="Incomplete multicast route"):
        Muninn().parse("nxos", 'dchal module 2 "mroutepd l3 show"', text.rstrip()[:-1])


def test_missing_memory() -> None:
    """A placeholder in RSS must leave the adjacent VSZ and command intact."""
    text = _capture("show_system_internal_processes_memory")
    result = Muninn().parse(
        "nxos",
        "show system internal processes memory",
        text.replace("219576", "N/A", 1),
    )
    process = result["processes"]["7482"]
    assert "rss" not in process
    assert process["vsz"] == 1053628
    assert process["command"] == "/opt/mtx/bin/grpc -i 2626 -I"


def test_meminfo_compatibility() -> None:
    """Both spellings tolerate additional counters and unsupported units."""
    directory = "show_system_internal_kernel_meminfo"
    text = _capture(directory)
    variant = text + "\nAnonHugePages: 0 kB\nMemFree: 1 MB\n"
    expected = _parse(directory, text)
    assert _parse(directory, variant) == expected
    assert (
        _parse("show_system_internal_system_internal_kernel_meminfo", variant)
        == expected
    )


def test_partial_peer_stats() -> None:
    """A down peer can omit the first timestamp and last counter."""
    directory = "slot_1_dpu_1_dpctl_hs_ha_peers_show"
    text = _capture(directory).replace("UP         26", "DOWN         ")
    text = text.replace("26         25", "26").replace("before_tx=0", "before_tx=--")
    result = _parse(directory, text)
    peer = result["keepalives"]["peers"]["198.18.0.20"]
    assert peer == {
        "src_port": 28680,
        "dst_port": 28680,
        "state": "DOWN",
        "last_rsp_rcvd": 26,
        "tx_count": 26,
    }
    freed = result["bulk_sync"]["tx_statistics"]["sessions_freed"]
    assert freed["By Destructor"] == {"count": 0, "after_tx": 0}


def test_missing_flow_fields() -> None:
    """Keep the destination port and policy in their original columns."""
    directory = "slot_1_dpu_3_quoted_dpctl_show_flow"
    text = _capture(directory).replace("1122      1121", "          1121", 1)
    text = text.replace("Net   2         0", "Net   2", 1)
    flow = _parse(directory, text)["sessions"]["22364293"]["1.646958.0.0.0"]
    assert "src_port" not in flow and flow["dst_port"] == 1121
    assert "ha_state_sync" not in flow and flow["policy_id"] == "2"


def test_missing_port_count() -> None:
    """Continue reading counters on a wrapped port with an empty first count."""
    directory = "slot_1_dpu_1_quoted_pdsctl_show_port_statistics"
    text = (
        _capture(directory)
        .replace("Eth1/1  ", "Ethernet1/123\n        ")
        .replace("6571", "", 1)
    )
    counters = _parse(directory, text)["interfaces"]["Ethernet1/123"]
    assert "FRAMES RX OK" not in counters
    assert counters["FRAMES RX ALL"] == 6571


def test_igmp_unresolved_route() -> None:
    """A missing interface in one context leaves the other route intact."""
    directory = "show_ip_igmp_internal_host-proxy_sg-cache"
    text = _capture(directory)
    second = text.split("\n", 1)[1].replace("default", "red").replace("Eth1/17", "")
    contexts = _parse(directory, text.replace("routes: 2", "routes: 4") + second)[
        "contexts"
    ]
    assert contexts["red"]["groups"]["231.1.1.1"]["80.80.80.1"] == {}
    assert contexts["default"]["groups"]["231.1.1.1"]["80.80.80.1"] == {
        "rpf_iif": "Ethernet1/17"
    }


def test_application_state() -> None:
    """Keep applications with a placeholder or an unfamiliar state."""
    directory = "show_system_internal_service-acceleration_agent_status"
    name = "A" * 41
    text = _capture(directory).replace("started", "unknown") + f"{name} pending restart"
    assert _parse(directory, text)["applications"] == {
        "HypershieldAgent": {},
        name: {"state": "pending restart"},
    }


def test_image_sizes() -> None:
    """Blank size columns must not consume the usage flag."""
    directory = "run_bash_sudo_docker_images"
    text = _capture(directory).replace("8.83MB", "   N/A").replace("0B", "  ", 1)
    assert _parse(directory, text)["images"]["cisco_sleep:latest"] == {
        "id": "22eaf3ddac71",
        "extra": "U",
    }


def test_policy_selectors() -> None:
    """Allow an unnamed rule with absent selectors and counts."""
    directory = "service_system_hypershield_connect_session_agwctl_policies_show"
    text = (
        _capture(directory)
        .replace("Rules:    2", "Rules:    --")
        .replace("0-65535", "--", 1)
    )
    text = "\n".join(row for row in text.splitlines() if "Rule Name:" not in row)
    policy = next(iter(_parse(directory, text)["policies"].values()))
    assert "total_rules" not in policy
    assert "rule_name" not in policy["rules"]["1"]
    assert policy["rules"]["1"]["destination"]["protocols"]["POLICY_PROTOCOL_TCP"] == []


def test_hardware_error_ports() -> None:
    """Counters and ports may be absent independently of the clearing time."""
    directory = "show_hardware_internal_errors_all"
    text = _capture(directory).replace("0000000000030003  8:0", "--", 1)
    text = "\n".join(row for row in text.splitlines() if "Last cleared" not in row)
    device = _parse(directory, text)["slots"]["1"]["ARARAT"]
    assert "last_cleared" not in device
    assert set(device["instances"]["0"]["196616"]) == {"name"}


@pytest.mark.parametrize(
    ("directory", "original", "replacement", "path"),
    [
        (
            "show_hardware_internal_tctrl_usd_dpll_state",
            "12800042",
            "--",
            "reference_clocks ZL30XXX_REF4P measured_freq_hz",
        ),
        ("show_hsrp_internal_event-history_debugs", "10587", "--", "events 0 pid"),
        (
            "show_hsrp_internal_event-history_msgs",
            "(1530)",
            "(--)",
            "messages 0 opcode_number",
        ),
        (
            "show_forwarding_internal_trace_mfib_v4-route-history",
            "131069",
            "N/A",
            "slots 1 1 32768 224.0.0.0/4 0.0.0.0 0 oifl_idx",
        ),
        (
            "dchal_module_1_mroutepd_l3_show",
            "g_index: 262181",
            "g_index: --",
            "vrf_bds 1 232.0.0.0 8 0.0.0.0 cscale_data g_index",
        ),
        (
            "show_hardware_internal_tctrl_usd_dpll_state",
            "3.281",
            "",
            "reference_clocks ZL30XXX_REF4P freq_err_ppm",
        ),
        ("show_vlan_internal_info", "1500", "--", "vdcs 1 1 mtu"),
        ("slot_1_dpu_1_dpctl_show_flow_--summary", "156", "N/A", "flow_records"),
        ("top_-n_1", "0:02.73", "       ", "processes 1 time_plus"),
        ("show_system_internal_flash", "1076712", "       ", "mounts /isan used_1k"),
        (
            "show_system_internal_processes_memory",
            "219576",
            "      ",
            "processes 7482 rss",
        ),
        ("show_system_internal_processes_memory", "Ssl", "   ", "processes 7482 stat"),
        (
            "service_system_hypershield_connect_session_agwctl_show_dpu",
            "0s  ",
            "    ",
            "dpus 1 last_ping",
        ),
        ("top_-n_1", "187 total", "-- total", "tasks total"),
        ("top_-n_1", "3.0 us", "-- us", "cpu_percent us"),
        ("top_-n_1", "5735.5 total", "-- total", "memory total_mib"),
        ("top_-n_1", "0:02.73 init", "0:02.73", "processes 1 command"),
        (
            "show_system_internal_processes_memory",
            "/opt/mtx/bin/grpc -i 2626 -I",
            "",
            "processes 7482 command",
        ),
        (
            "show_system_internal_dme_candidate-list",
            "11369",
            "     ",
            "candidates session-3 pid_holding_lock",
        ),
        (
            "show_system_internal_flash",
            "proc\n/sys",
            "\n/sys",
            "mounts /proc filesystem",
        ),
        (
            "show_ip_pim_vrf_internal",
            "no          no",
            "            no",
            "vrfs default bfd_enabled",
        ),
        (
            "service_system_hypershield_connect_session_agwctl_show_dpu",
            "1.165.0",
            "       ",
            "dpus 1 datapath",
        ),
    ],
)
def test_absent_fields(
    directory: str, original: str, replacement: str, path: str
) -> None:
    """Omit just the edited field without changing any adjacent values."""
    text = _capture(directory)
    expected = _parse(directory, text)
    entry: Any = expected
    *parents, field = path.split()
    for key in parents:
        entry = entry[int(key)] if isinstance(entry, list) else entry[key]
    del entry[field]
    assert _parse(directory, text.replace(original, replacement, 1)) == expected


@pytest.mark.parametrize(
    ("directory", "name"),
    [
        ("show_system_internal_flash", "/proc"),
        ("show_ip_pim_vrf_internal", "default"),
        ("show_system_internal_dme_candidate-list", "session-3"),
        ("run_bash_sudo_docker_images", "cisco_sleep:latest"),
    ],
)
def test_wrapped_name(directory: str, name: str) -> None:
    """A wrapped identifier retains the same fields as a single-line one."""
    text = _capture(directory)
    long_name = name + "x" * 45
    wrapped = text.replace(name, long_name + "\n" + " " * len(name), 1)
    assert _parse(directory, wrapped) == _parse(
        directory, text.replace(name, long_name, 1)
    )


def test_garbage_in_short_rows() -> None:
    """Short numeric tables still reject malformed data."""
    directory = "run_bash_sudo_docker_images"
    with pytest.raises(ParseError, match="bad bad row"):
        _parse(directory, _capture(directory) + "\nbad bad row")
    directory = "slot_1_dpu_1_quoted_pdsctl_show_port_statistics"
    with pytest.raises(ParseError, match="BAD ROW"):
        _parse(directory, _capture(directory) + "\n        BAD ROW")
