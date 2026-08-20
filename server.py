from http.server import HTTPServer, SimpleHTTPRequestHandler
import json
import csv
import os
from datetime import datetime


PORT = 8000
LOG_FILE = "intrusion_alerts.csv"


class IDSHandler(SimpleHTTPRequestHandler):

    def send_json(self, data):

        response = json.dumps(data)

        self.send_response(200)

        self.send_header(
            "Content-Type",
            "application/json; charset=utf-8"
        )

        self.send_header(
            "Cache-Control",
            "no-cache"
        )

        self.end_headers()

        self.wfile.write(
            response.encode("utf-8")
        )


    def get_alerts(self):

        alerts = []

        if not os.path.exists(LOG_FILE):
            return alerts

        try:

            with open(
                LOG_FILE,
                "r",
                encoding="utf-8-sig"
            ) as file:

                reader = csv.DictReader(file)

                for row in reader:

                    alerts.append({
                        "time": row.get("Time", ""),
                        "source": row.get("Source IP", ""),
                        "destination": row.get(
                            "Destination IP", ""
                        ),
                        "port": row.get("Port", ""),
                        "detection": row.get(
                            "Detection Type", ""
                        ),
                        "severity": row.get(
                            "Severity", ""
                        )
                    })

        except Exception as error:

            print("CSV error:", error)

        return alerts


    def do_GET(self):

        # -----------------------------------------
        # ALERT API
        # -----------------------------------------

        if self.path == "/alerts":

            alerts = self.get_alerts()

            self.send_json(alerts)

            return


        # -----------------------------------------
        # STATISTICS API
        # -----------------------------------------

        if self.path == "/stats":

            alerts = self.get_alerts()

            critical = 0
            high = 0
            medium = 0
            low = 0

            port_scan = 0
            anomaly = 0
            suspicious = 0
            flood = 0
            unknown = 0

            for alert in alerts:

                severity = alert["severity"].upper()

                detection = (
                    alert["detection"]
                    .upper()
                )

                if severity == "CRITICAL":
                    critical += 1

                elif severity == "HIGH":
                    high += 1

                elif severity == "MEDIUM":
                    medium += 1

                elif severity == "LOW":
                    low += 1


                if "PORT SCAN" in detection:
                    port_scan += 1

                if "ANOMAL" in detection:
                    anomaly += 1

                if "SUSPICIOUS" in detection:
                    suspicious += 1

                if "FLOOD" in detection:
                    flood += 1

                if "UNKNOWN" in detection:
                    unknown += 1


            stats = {

                "total": len(alerts),

                "critical": critical,

                "high": high,

                "medium": medium,

                "low": low,

                "port_scan": port_scan,

                "anomaly": anomaly,

                "suspicious": suspicious,

                "flood": flood,

                "unknown": unknown,

                "updated": datetime.now().strftime(
                    "%H:%M:%S"
                )
            }

            self.send_json(stats)

            return


        # -----------------------------------------
        # WEBSITE
        # -----------------------------------------

        super().do_GET()


print()
print("=" * 60)
print("          VIRTUAL IDS SECURITY DASHBOARD")
print("=" * 60)

print()
print("Server running at:")

print()
print("http://localhost:8000/website/")

print()
print("Press CTRL + C to stop.")
print()


server = HTTPServer(
    ("localhost", PORT),
    IDSHandler
)

server.serve_forever()