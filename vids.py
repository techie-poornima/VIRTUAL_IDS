import subprocess
import time
import csv
import statistics
from collections import defaultdict
from datetime import datetime


# ============================================================
# VIRTUAL INTRUSION DETECTION SYSTEM
# Pure Python - No external libraries
# ============================================================

LOG_FILE = "intrusion_alerts.csv"

CHECK_INTERVAL = 5

PORT_SCAN_LIMIT = 10
CONNECTION_LIMIT = 30
ANOMALY_Z_SCORE = 3


# ============================================================
# GLOBAL DATA
# ============================================================

normal_history = []

known_connections = set()

alert_history = set()


# ============================================================
# CREATE LOG FILE
# ============================================================

def create_log_file():

    try:

        with open(LOG_FILE, "x", newline="") as file:

            writer = csv.writer(file)

            writer.writerow([
                "Time",
                "Source IP",
                "Destination IP",
                "Port",
                "Detection Type",
                "Severity"
            ])

    except FileExistsError:

        pass


# ============================================================
# ALERT FUNCTION
# ============================================================

def alert(
    source,
    destination,
    port,
    detection_type,
    severity
):

    key = (
        source,
        destination,
        str(port),
        detection_type
    )

    if key in alert_history:

        return

    alert_history.add(key)

    current_time = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    # Save to CSV
    with open(
        LOG_FILE,
        "a",
        newline=""
    ) as file:

        writer = csv.writer(file)

        writer.writerow([
            current_time,
            source,
            destination,
            port,
            detection_type,
            severity
        ])

    # Display alert
    print()
    print("=" * 65)
    print("             !!! INTRUSION DETECTED !!!")
    print("=" * 65)

    print("Time        :", current_time)
    print("Source IP   :", source)
    print("Destination :", destination)
    print("Port        :", port)
    print("Detection   :", detection_type)
    print("Severity    :", severity)

    print("=" * 65)


# ============================================================
# GET NETWORK CONNECTIONS
# ============================================================

def get_connections():

    connections = []

    try:

        result = subprocess.check_output(
            "netstat -ano",
            shell=True,
            text=True,
            stderr=subprocess.DEVNULL
        )

        lines = result.splitlines()

        for line in lines:

            line = line.strip()

            if not line.startswith("TCP"):

                continue

            parts = line.split()

            if len(parts) < 4:

                continue

            local_address = parts[1]

            remote_address = parts[2]

            state = parts[3]

            if remote_address == "0.0.0.0:0":

                continue

            try:

                local_ip, local_port = split_address(
                    local_address
                )

                remote_ip, remote_port = split_address(
                    remote_address
                )

            except:

                continue

            connections.append({
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "state": state
            })

    except Exception as error:

        print(
            "[ERROR] Could not read network connections:",
            error
        )

    return connections


# ============================================================
# SPLIT IP ADDRESS AND PORT
# ============================================================

def split_address(address):

    parts = address.rsplit(":", 1)

    if len(parts) != 2:

        raise ValueError(
            "Invalid network address"
        )

    ip = parts[0]

    port = int(parts[1])

    return ip, port


# ============================================================
# DETECT SUSPICIOUS PORTS
# ============================================================

def detect_suspicious_ports(connections):

    suspicious_ports = {

        21: "FTP",
        22: "SSH",
        23: "TELNET",
        25: "SMTP",
        135: "RPC",
        139: "NETBIOS",
        445: "SMB",
        1433: "MSSQL",
        3306: "MYSQL",
        3389: "RDP",
        5900: "VNC"

    }

    for connection in connections:

        port = connection["remote_port"]

        if port in suspicious_ports:

            service = suspicious_ports[port]

            alert(
                connection["local_ip"],
                connection["remote_ip"],
                port,
                "Suspicious " + service + " Connection",
                "MEDIUM"
            )


# ============================================================
# DETECT POSSIBLE PORT SCANNING
# ============================================================

def detect_port_scan(connections):

    scanned_ports = defaultdict(set)

    for connection in connections:

        source = connection["local_ip"]

        destination = connection["remote_ip"]

        port = connection["remote_port"]

        key = (
            source,
            destination
        )

        scanned_ports[key].add(port)

    for key in scanned_ports:

        source = key[0]

        destination = key[1]

        ports = scanned_ports[key]

        if len(ports) >= PORT_SCAN_LIMIT:

            port_list = ",".join(
                str(p)
                for p in sorted(ports)
            )

            alert(
                source,
                destination,
                port_list,
                "Possible Port Scanning",
                "HIGH"
            )


# ============================================================
# DETECT CONNECTION FLOOD
# ============================================================

def detect_connection_flood(connections):

    source_count = defaultdict(int)

    for connection in connections:

        source = connection["local_ip"]

        source_count[source] += 1

    for source in source_count:

        count = source_count[source]

        if count >= CONNECTION_LIMIT:

            alert(
                source,
                "LOCAL COMPUTER",
                "-",
                "Possible Connection Flood",
                "HIGH"
            )


# ============================================================
# UNKNOWN / ANOMALY DETECTION
# ============================================================

def detect_anomaly(connections):

    current_count = len(connections)

    if current_count == 0:

        return

    normal_history.append(
        current_count
    )

    # We need some normal traffic first
    if len(normal_history) < 10:

        return

    recent = normal_history[-20:]

    average = statistics.mean(
        recent
    )

    if len(recent) >= 2:

        deviation = statistics.stdev(
            recent
        )

    else:

        deviation = 0

    if deviation == 0:

        return

    z_score = (
        current_count - average
    ) / deviation

    # Unusual network behavior
    if z_score >= ANOMALY_Z_SCORE:

        alert(
            "Multiple Sources",
            "LOCAL COMPUTER",
            "-",
            "UNKNOWN / ANOMALOUS BEHAVIOR",
            "CRITICAL"
        )

        print(
            "Anomaly Score:",
            round(z_score, 2)
        )


# ============================================================
# DETECT NEW CONNECTIONS
# ============================================================

def show_new_connections(connections):

    for connection in connections:

        key = (
            connection["local_ip"],
            connection["remote_ip"],
            connection["remote_port"]
        )

        if key not in known_connections:

            known_connections.add(key)

            print(
                "[+] New connection:",
                connection["remote_ip"],
                ":",
                connection["remote_port"]
            )


# ============================================================
# DISPLAY STATUS
# ============================================================

def display_status(connections):

    current_time = datetime.now().strftime(
        "%H:%M:%S"
    )

    print()
    print(
        "[" + current_time + "]",
        "Active connections:",
        len(connections)
    )


# ============================================================
# START IDS
# ============================================================

def start_ids():

    create_log_file()

    print()
    print("=" * 65)
    print("        VIRTUAL INTRUSION DETECTION SYSTEM")
    print("=" * 65)

    print()
    print("Running in SOFTWARE-ONLY mode")
    print()
    print("Detection modules:")
    print("  [1] Network monitoring")
    print("  [2] Suspicious port detection")
    print("  [3] Port scan detection")
    print("  [4] Connection flood detection")
    print("  [5] Anomaly detection")
    print("  [6] Unknown behavior detection")
    print("  [7] Intrusion logging")

    print()
    print("No external Python packages required.")
    print()
    print("Starting monitoring...")
    print("Press CTRL + C to stop.")
    print()

    while True:

        try:

            connections = get_connections()

            display_status(
                connections
            )

            show_new_connections(
                connections
            )

            detect_suspicious_ports(
                connections
            )

            detect_port_scan(
                connections
            )

            detect_connection_flood(
                connections
            )

            detect_anomaly(
                connections
            )

            time.sleep(
                CHECK_INTERVAL
            )

        except KeyboardInterrupt:

            print()
            print()
            print(
                "[+] Virtual IDS stopped."
            )

            break

        except Exception as error:

            print(
                "[ERROR]:",
                error
            )

            time.sleep(3)


# ============================================================
# PROGRAM START
# ============================================================

if __name__ == "__main__":

    start_ids()