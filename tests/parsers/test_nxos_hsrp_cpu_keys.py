"""Exercise NX-OS interface and PID keys with edits to captured output."""

from pathlib import Path

from muninn import Muninn

_NXOS = Path(__file__).parent / "nxos"


def test_hsrp_groups_share_interface(runtime: Muninn) -> None:
    """Keep both groups when the interface name itself contains a slash."""
    text = (_NXOS / "show_hsrp_all/003_mixed_states/input.txt").read_text()
    text = text.replace("Vlan123", "Ethernet1/2").replace("Vlan456", "Ethernet1/2")
    interfaces = runtime.parse("nxos", "show hsrp all", text)["interfaces"]
    groups = interfaces["Ethernet1/2"]["address_families"]["IPv4"]["groups"]
    assert groups["123"]["virtual_ip"] == "10.0.2.1"
    assert groups["456"]["virtual_ip"] == "10.0.3.1"


def test_cpu_process_name(runtime: Muninn) -> None:
    """Preserve the full process name when different PIDs share it."""
    text = (_NXOS / "show_processes_cpu/001_basic/input.txt").read_text()
    text = text.replace("portmap", "worker/0 task").replace(
        "rpc.statd", "worker/0 task"
    )
    processes = runtime.parse("nxos", "show processes cpu", text)["processes"]
    assert processes["2828"]["name"] == processes["2866"]["name"] == "worker/0 task"
    assert processes["2828"]["invoked"] == 6
    assert processes["2866"]["invoked"] == 8
