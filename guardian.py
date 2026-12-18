# Import library
import csv
import os
import re
import subprocess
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
MAX_HEAL_ATTEMPTS = policy["guardian"].get("max_heal_attempts", 3)
PLAYBOOK = "deploy_golden.yaml"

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

# Prepare CSV & Incident Report files
CSV_FILE = f"monitoring_log_{xyz}.csv"
REPORT_FILE = f"incident_report_{xyz}.md"

CSV_HEADER = [
    "timestamp", "cycle", "device", "code",
    "item", "expected", "actual", "status", "action"
]

if not os.path.exists(CSV_FILE) or os.path.getsize(CSV_FILE) == 0:
    with open(CSV_FILE, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(CSV_HEADER)

if not os.path.exists(REPORT_FILE):
    with open(REPORT_FILE, "w") as f:
        f.write(f"# Incident Report - GUARDIAN-{xyz}\n\n")


def append_report(text):
    with open(REPORT_FILE, "a") as f:
        f.write(text)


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


# Run Ansible remediation ONLY on drifted hosts
def run_ansible_heal(drifted_hosts):
    limit_str = ",".join(sorted(set(drifted_hosts)))
    cmd = [
        "ansible-playbook",
        "-i", "inventory.yaml",
        PLAYBOOK,
        "--limit", limit_str,
    ]
    print(f"[HEAL] running: {' '.join(cmd)}")
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300,
        )
        recap = ""
        if "PLAY RECAP" in proc.stdout:
            recap = "PLAY RECAP" + proc.stdout.split("PLAY RECAP")[-1].strip()
        else:
            recap = proc.stdout.strip() or proc.stderr.strip()

        print(f"[HEAL] exit code: {proc.returncode}")
        return proc.returncode, recap, limit_str
    except subprocess.TimeoutExpired:
        print("[HEAL] ERROR: Ansible playbook timed out after 300s")
        return -1, "TIMEOUT after 300s", limit_str


# Main monitoring & self-healing loop
def main():
    cycle = 0
    incident_id = 0
    active_incident = None

    print(
        f"[GUARDIAN-{xyz}] monitoring "
        f"{', '.join(d['name'] for d in devices)} "
        f"every {poll_interval}s (max heals: {MAX_HEAL_ATTEMPTS})"
    )

    try:
        while True:
            start = time.time()
            cycle += 1

            now = datetime.now()
            timestamp = now.strftime("%Y-%m-%d %H:%M:%S")

            print(f"\n[{timestamp}] === cycle {cycle} ===")

            results = poll_all()

            drifted_items = []
            drifted_hosts = []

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
                        drifted_items.append((name, check))
                        drifted_hosts.append(name)
                    else:
                        print(f"[UNREACHABLE] {name} {check['code']} {check['item']}")

            # Determine action for this cycle
            action_map = {}

            if drifted_items:
                # Open new incident if none is active
                if active_incident is None:
                    incident_id += 1
                    active_incident = {
                        "id": incident_id,
                        "detected_at": now,
                        "detected_str": timestamp,
                        "attempts": 0,
                        "escalated": False,
                    }
                    print(f"[INCIDENT #{incident_id}] OPENED at {timestamp}")
                    table_rows = "\n".join(
                        f"| {dev_name} | {chk['code']} | {chk['item']} | {chk['actual']} |"
                        for dev_name, chk in drifted_items
                    )
                    append_report(
                        f"## Incident #{incident_id} - detected {timestamp}\n\n"
                        "| Device | Code | Item | Actual |\n"
                        "| --- | --- | --- | --- |\n"
                        f"{table_rows}\n\n"
                    )

                # Heal if under max attempts
                if active_incident["attempts"] < MAX_HEAL_ATTEMPTS:
                    active_incident["attempts"] += 1
                    attempt_num = active_incident["attempts"]
                    print(
                        f"[HEAL {attempt_num}/{MAX_HEAL_ATTEMPTS}] "
                        f"remediating {', '.join(sorted(set(drifted_hosts)))}"
                    )
                    rc, recap, limit_str = run_ansible_heal(drifted_hosts)
                    append_report(
                        f"### Remediation attempt {attempt_num}\n"
                        f"`ansible-playbook -i inventory.yaml deploy_golden.yaml "
                        f"--limit {limit_str}` -> exit {rc}\n\n"
                        f"```text\n{recap}\n```\n\n"
                    )
                    for dev_name, chk in drifted_items:
                        action_map[(dev_name, chk["code"])] = "TRIGGER_ANSIBLE"
                else:
                    if not active_incident["escalated"]:
                        active_incident["escalated"] = True
                        print(
                            f"[ESCALATE_HUMAN] Incident #{active_incident['id']} "
                            f"still drifting after {MAX_HEAL_ATTEMPTS} attempts!"
                        )
                        append_report(
                            f"### Escalated ({timestamp})\n"
                            f"Status: **ESCALATE_HUMAN** after "
                            f"{MAX_HEAL_ATTEMPTS} failed remediation attempts. "
                            "Manual intervention required.\n\n---\n\n"
                        )
                    for dev_name, chk in drifted_items:
                        action_map[(dev_name, chk["code"])] = "ESCALATE_HUMAN"

            else:
                # No drift found -> verify recovery if an incident was open
                if active_incident is not None:
                    ttr = int((now - active_incident["detected_at"]).total_seconds())
                    print(
                        f"[VERIFIED_RECOVERED] Incident #{active_incident['id']} "
                        f"recovered in {ttr}s after {active_incident['attempts']} attempt(s)"
                    )
                    append_report(
                        f"### Verified recovered ({timestamp})\n"
                        f"Time to recover: **{ttr} s** after "
                        f"{active_incident['attempts']} attempt(s).\n\n---\n\n"
                    )
                    for name, checks in results:
                        for check in checks:
                            if check["status"] == "COMPLIANT":
                                action_map[(name, check["code"])] = "VERIFIED_RECOVERED"
                    active_incident = None

            # Write all 21 rows to CSV
            rows = []
            for name, checks in results:
                for check in checks:
                    status = check["status"]
                    action = action_map.get((name, check["code"]), "NONE")
                    rows.append([
                        timestamp,
                        cycle,
                        name,
                        check["code"],
                        check["item"],
                        check["expected"],
                        check["actual"],
                        status,
                        action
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
        print(f"Report saved: {REPORT_FILE}")


if __name__ == "__main__":
    main()
