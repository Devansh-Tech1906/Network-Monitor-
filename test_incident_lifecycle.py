from detection.correlation_engine import CorrelationEngine
from detection.incident_engine import IncidentEngine


# ============================================================
# SETUP
# ============================================================

correlation_engine = CorrelationEngine()

incident_engine = IncidentEngine(
    correlation_engine
)


# ============================================================
# TEST ALERTS
# ============================================================

alert_1 = {

    "timestamp":
        "2026-09-01T12:00:00.000",

    "type":
        "DNS_DOMAIN_ANOMALY",

    "severity":
        "MEDIUM",

    "source_ip":
        "192.168.44.128",

    "destination_ip":
        "192.168.44.2"
}


alert_2 = {

    "timestamp":
        "2026-09-01T12:00:01.000",

    "type":
        "DNS_DIVERSITY",

    "severity":
        "MEDIUM",

    "source_ip":
        "192.168.44.128",

    "destination_ip":
        "192.168.44.2"
}


# ============================================================
# PROCESS ALERTS
# ============================================================

print()
print("=" * 70)
print("INCIDENT LIFECYCLE TEST")
print("=" * 70)


incident_1 = (
    incident_engine.process_alert(
        alert_1
    )
)


print()
print("Alert 1")
print(
    "Incident:",
    incident_1
)


incident_2 = (
    incident_engine.process_alert(
        alert_2
    )
)


print()
print("Alert 2")
print(
    "Incident:",
    incident_2
)


# ============================================================
# CHECK ACTIVE INCIDENT
# ============================================================

source_ip = (
    "192.168.44.128"
)


active = (
    incident_engine.get_active_incident(
        source_ip
    )
)


print()
print("-" * 70)
print("ACTIVE INCIDENT")
print("-" * 70)

print(
    "Status:",
    active.get("status")
    if active
    else None
)


# ============================================================
# RESOLVE
# ============================================================

resolved = (
    incident_engine.resolve_incident(
        source_ip
    )
)


print()
print("-" * 70)
print("RESOLVE INCIDENT")
print("-" * 70)

print(
    "Resolved:",
    resolved
)


# ============================================================
# VERIFY REMOVED FROM ACTIVE
# ============================================================

active_after = (
    incident_engine.get_active_incident(
        source_ip
    )
)


print()
print("-" * 70)
print("AFTER RESOLUTION")
print("-" * 70)

print(
    "Active incident:",
    active_after
)


# ============================================================
# FINAL CHECK
# ============================================================

print()
print("=" * 70)

if (
    resolved
    and resolved.get("status") == "RESOLVED"
    and active_after is None
):

    print(
        "✅ INCIDENT LIFECYCLE TEST PASSED"
    )

else:

    print(
        "❌ INCIDENT LIFECYCLE TEST FAILED"
    )

print("=" * 70)
