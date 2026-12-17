from detection.correlation_engine import (
    CorrelationEngine
)

from detection.incident_engine import (
    IncidentEngine
)


# ============================================================
# CREATE ENGINES
# ============================================================

correlation_engine = (
    CorrelationEngine(
        window=60
    )
)

incident_engine = IncidentEngine(
    correlation_engine
)


# ============================================================
# TEST SOURCE
# ============================================================

source_ip = "192.168.44.128"


# ============================================================
# ALERT 1
# ============================================================

alert_1 = {

    "timestamp":
        "2026-09-01T12:00:00.000",

    "type":
        "DNS_DOMAIN_ANOMALY",

    "severity":
        "MEDIUM",

    "source_ip":
        source_ip,

    "destination_ip":
        "192.168.44.2"
}


# ============================================================
# ALERT 2
# ============================================================

alert_2 = {

    "timestamp":
        "2026-09-01T12:00:01.000",

    "type":
        "DNS_DIVERSITY",

    "severity":
        "MEDIUM",

    "source_ip":
        source_ip,

    "destination_ip":
        "192.168.44.2"
}


# ============================================================
# ALERT 3
# ============================================================

alert_3 = {

    "timestamp":
        "2026-09-01T12:00:02.000",

    "type":
        "DNS_QUERY_BURST",

    "severity":
        "MEDIUM",

    "source_ip":
        source_ip,

    "destination_ip":
        "192.168.44.2"
}


# ============================================================
# PROCESS ALERT 1
# ============================================================

incident_1 = (
    incident_engine.process_alert(
        alert_1
    )
)


print()
print("=" * 65)
print("INCIDENT DEDUPLICATION TEST")
print("=" * 65)

print()
print(
    "Alert 1:",
    alert_1["type"]
)

print(
    "Incident:",
    incident_1
)


# ============================================================
# PROCESS ALERT 2
# ============================================================

incident_2 = (
    incident_engine.process_alert(
        alert_2
    )
)


print()
print(
    "Alert 2:",
    alert_2["type"]
)

print(
    "Incident:",
    incident_2
)


# ============================================================
# PROCESS ALERT 3
# ============================================================

incident_3 = (
    incident_engine.process_alert(
        alert_3
    )
)


print()
print(
    "Alert 3:",
    alert_3["type"]
)

print(
    "Incident:",
    incident_3
)


# ============================================================
# CHECK OBJECT IDENTITY
# ============================================================

print()
print("-" * 65)

print(
    "INCIDENT IDENTITY CHECK"
)

print("-" * 65)

# ============================================================
# CHECK DEDUPLICATION
# ============================================================

active_incident = (
    incident_engine.get_active_incident(
        source_ip
    )
)


print()
print("-" * 65)

print(
    "INCIDENT DEDUPLICATION CHECK"
)

print("-" * 65)


print(
    "Incident created after Alert 2:",
    incident_2 is not None
)


print(
    "Incident updated after Alert 3:",
    incident_3 is not None
)


print(
    "Active incident exists:",
    active_incident is not None
)


print(
    "Active incident count:",
    len(
        incident_engine.get_active_incidents()
    )
)


print(
    "Final alert count:",
    active_incident["alert_count"]
)

# ============================================================
# FINAL ACTIVE INCIDENT
# ============================================================

active = (
    incident_engine
    .get_active_incident(
        source_ip
    )
)


print()
print("-" * 65)

print(
    "FINAL ACTIVE INCIDENT"
)

print("-" * 65)

print(
    f"Source       : "
    f"{active['source_ip']}"
)

print(
    f"Score        : "
    f"{active['incident_score']}/100"
)

print(
    f"Severity     : "
    f"{active['severity']}"
)

print(
    f"Alert Count  : "
    f"{active['alert_count']}"
)

print(
    f"Detections   : "
    f"{active['detection_types']}"
)

print(
    f"Status       : "
    f"{active['status']}"
)

print()
print("=" * 65)
print("TEST COMPLETE")
print("=" * 65)
