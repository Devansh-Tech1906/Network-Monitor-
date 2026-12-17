from detection.engine import DetectionEngine
from detection.incident_engine import IncidentEngine


# ============================================================
# CREATE ENGINES
# ============================================================

detection_engine = DetectionEngine()

incident_engine = IncidentEngine(
    detection_engine.correlation_engine
)


# ============================================================
# TEST SOURCE
# ============================================================

source_ip = "192.168.44.128"


# ============================================================
# DNS EVENT
# ============================================================

dns_event = {

    "protocol": "DNS",

    "dns": {

        "source_ip": source_ip,

        "dns_server": "192.168.44.2",

        "domain":
            "x9k7m2q8v4z1p6n3.example.com",

        "query_type": "A"
    }
}


# ============================================================
# DETECTION
# ============================================================

alerts = detection_engine.process(
    dns_event
)


print()
print("=" * 60)
print("DETECTION ENGINE TEST")
print("=" * 60)

print(
    f"Generated alerts: {len(alerts)}"
)


# ============================================================
# SEND ALERTS TO INCIDENT ENGINE
# ============================================================

for alert in alerts:

    print()

    print(
        f"Type     : {alert.get('type')}"
    )

    print(
        f"Severity : {alert.get('severity')}"
    )

    print(
        f"Source   : {alert.get('source_ip')}"
    )


    # --------------------------------------------------------
    # IncidentEngine owns correlation
    # --------------------------------------------------------

    incident = (
        incident_engine.process_alert(
            alert
        )
    )


# ============================================================
# CHECK CORRELATION
# ============================================================

related = (
    detection_engine.correlation_engine
    .get_related_alerts(
        source_ip
    )
)


print()
print("-" * 60)
print("CORRELATION RESULT")
print("-" * 60)

print(
    f"Source IP   : {source_ip}"
)

print(
    f"Alert Count : {len(related)}"
)

print(
    "Alert Types :",
    detection_engine.correlation_engine
    .get_alert_types(
        source_ip
    )
)

print("=" * 60)
