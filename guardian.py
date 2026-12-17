# Import library
import csv
import os
import re
import time
import yaml

from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from netmiko import ConnectHandler

# Read configuration
with open("desired_state.yaml") as f:
    policy = yaml.safe_load(f)

with open("inventory.yaml") as f:
    inventory = yaml.safe_load(f)

xyz = str(policy["npm_xyz"])
syslog_server = policy["syslog_server"]
router_policy = policy["router_policy"]
switch_policy = policy["switch_policy"]

poll_interval = policy["guardian"]["poll_interval"]

# Read all devices from inventory
global_vars = inventory["all"]["vars"]
devices = []

for group_name in ("routers", "switches"):
    group = inventory["all"]["children"][group_name]

    for name, settings in group["hosts"].items():
        devices.append({
            "name": name,
            "role": group_name,
            "host": settings["ansible_host"],
            "username": global_vars["ansible_user"],
            "password": global_vars["ansible_password"],
            "secret": global_vars["ansible_become_password"],
        })

# Prepare CSV
CSV_FILE = f"monitoring_log_{xyz}.csv"

CSV_HEADER = [
    "timestamp", "cycle", "device", "code",
    "item", "expected", "actual", "status", "action"
]

if not os.path.exists(CSV_FILE) or os.path.getsize(CSV_FILE) == 0:
    with open(CSV_FILE, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(CSV_HEADER)


# GS-01: Check hostname
def check_hostname(conn, dev):
    expected = f'{dev["name"]}-{xyz}'
    prompt = conn.find_prompt().strip()
    actual = re.sub(r"[#>]\s*$", "", prompt).strip()

    status = "COMPLIANT" if actual == expected else "DRIFT"

    return {
        "code": "GS-01",
        "item": "hostname",
        "expected": expected,
        "actual": actual,
        "status": status
    }


# GS-02: Check syslog
def check_syslog(conn, dev):
    expected = f"logging host {syslog_server}"

    output = conn.send_command(
        "show running-config | include logging host"
    )

    actual = expected if expected in output.splitlines() else "missing"

    status = "COMPLIANT" if actual == expected else "DRIFT"

    return {
        "code": "GS-02",
        "item": "syslog",
        "expected": expected,
        "actual": actual,
        "status": status
    }


# GS-03: Check router loopback
def check_loopback(conn, dev):
    loop = router_policy["loopback"]
    name = loop["name"]
    expected_ip = loop["ip"] + "/32"
    expected_desc = loop["description"]

    brief = conn.send_command(
        f"show ip interface brief | include {name}"
    )

    config = conn.send_command(
        f"show running-config interface {name}"
    )

    if not brief.strip():
        actual = "missing"
        status = "DRIFT"
    else:
        parts = brief.split()
        ip = parts[1] if len(parts) > 1 else "unknown"
        interface_status = parts[-2] if len(parts) >= 3 else "unknown"
        protocol = parts[-1] if len(parts) >= 3 else "unknown"

        description = re.search(
            r"^\s*description\s+(.+)$",
            config,
            re.MULTILINE
        )

        actual_desc = description.group(1).strip() if description else "missing"

        actual = (
            f"IP={ip}, status={interface_status}/{protocol}, "
            f"description={actual_desc}"
        )

        ip_ok = ip == loop["ip"]
        state_ok = interface_status == "up" and protocol == "up"
        desc_ok = actual_desc == expected_desc

        status = "COMPLIANT" if ip_ok and state_ok and desc_ok else "DRIFT"

    return {
        "code": "GS-03",
        "item": name,
        "expected": f"{expected_ip}, up/up, {expected_desc}",
        "actual": actual,
        "status": status
    }


# GS-04: Check switch VLAN
def check_vlan(conn, dev):
    vlan_id = switch_policy["vlan"]["id"]
    vlan_name = switch_policy["vlan"]["name"]

    output = conn.send_command("show vlan brief")

    found = None

    for line in output.splitlines():
        match = re.match(rf"^\s*{vlan_id}\s+(\S+)", line)
        if match:
            found = match.group(1)
            break

    actual = found if found else "missing"
    status = "COMPLIANT" if actual == vlan_name else "DRIFT"

    return {
        "code": "GS-04",
        "item": f"VLAN {vlan_id}",
        "expected": vlan_name,
        "actual": actual,
        "status": status
    }


# Poll one device
def poll_device(dev):
    checks = []

    try:
        connection_data = {
            "device_type": "cisco_ios",
            "host": dev["host"],
            "username": dev["username"],
            "password": dev["password"],
            "secret": dev["secret"],
            "conn_timeout": 10,
            "auth_timeout": 10,
            "banner_timeout": 10,
        }

        with ConnectHandler(**connection_data) as conn:
            conn.enable()

            checks.append(check_hostname(conn, dev))
            checks.append(check_syslog(conn, dev))

            if dev["role"] == "routers":
                checks.append(check_loopback(conn, dev))
            else:
                checks.append(check_vlan(conn, dev))

    except Exception as error:
        print(f"[ERROR] {dev['name']}: {error}")

        if dev["role"] == "routers":
            codes = [
                ("GS-01", "hostname"),
                ("GS-02", "syslog"),
                ("GS-03", router_policy["loopback"]["name"]),
            ]
        else:
            codes = [
                ("GS-01", "hostname"),
                ("GS-02", "syslog"),
                ("GS-04", f'VLAN {switch_policy["vlan"]["id"]}'),
            ]

        checks = [
            {
                "code": code,
                "item": item,
                "expected": "reachable device",
                "actual": "SSH connection failed",
                "status": "UNREACHABLE"
            }
            for code, item in codes
        ]

    return dev["name"], checks


# Poll all devices in parallel
def poll_all():
    with ThreadPoolExecutor(max_workers=7) as pool:
        results = list(pool.map(poll_device, devices))

    return results


# Main monitoring loop
def main():
    cycle = 0

    print(
        f"[GUARDIAN-{xyz}] monitoring "
        f"{', '.join(d['name'] for d in devices)} "
        f"every {poll_interval}s"
    )

    try:
        while True:
            start = time.time()
            cycle += 1

            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            print(f"\n[{timestamp}] === cycle {cycle} ===")

            results = poll_all()

            rows = []

            for name, checks in results:
                for check in checks:
                    status = check["status"]

                    if status == "COMPLIANT":
                        print(f"[OK] {name} {check['code']} {check['item']}")
                    elif status == "DRIFT":
                        print(
                            f"[DRIFT] {name} {check['code']} "
                            f"{check['item']}: {check['actual']}"
                        )
                    else:
                        print(f"[UNREACHABLE] {name} {check['code']} {check['item']}")

                    rows.append([
                        timestamp,
                        cycle,
                        name,
                        check["code"],
                        check["item"],
                        check["expected"],
                        check["actual"],
                        status,
                        "NONE"
                    ])

            with open(CSV_FILE, "a", newline="") as f:
                writer = csv.writer(f)
                writer.writerows(rows)

            elapsed = time.time() - start
            print(f"polled {len(devices)} devices in {elapsed:.2f}s")

            remaining = max(0, poll_interval - elapsed)
            time.sleep(remaining)

    except KeyboardInterrupt:
        print("\n[GUARDIAN] Monitoring stopped by user.")
        print(f"Log saved: {CSV_FILE}")


if __name__ == "__main__":
    main()
