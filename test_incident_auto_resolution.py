import time

from detection.correlation_engine import (
    CorrelationEngine
)

from detection.incident_engine import (
    IncidentEngine
)


# ============================================================
# USE A VERY SHORT TEST WINDOW
# ============================================================

correlation_engine = (
    CorrelationEngine(
        window=2
    )
)


incident_engine = (
    IncidentEngine(
        correlation_engine
    )
)


source_ip = (
    "10.50.50.50"
)


destination_ip = (
    "10.50.50.1"
)


# ============================================================
# TEST ALERTS
# ============================================================

alert_1 = {

    "timestamp":
        "2026-09-01T14:00:00.000",

    "type":
        "DNS_DOMAIN_ANOMALY",

    "severity":
        "MEDIUM",

    "source_ip":
        source_ip,

    "destination_ip":
        destination_ip
}


alert_2 = {

    "timestamp":
        "2026-09-01T14:00:01.000",

    "type":
        "DNS_DIVERSITY",

    "severity":
        "MEDIUM",

    "source_ip":
        source_ip,

    "destination_ip":
        destination_ip
}


# ============================================================
# CREATE INCIDENT
# ============================================================

print()
print("=" * 70)
print("AUTOMATIC INCIDENT RESOLUTION TEST")
print("=" * 70)


print()
print("[1] Processing alerts...")


incident_engine.process_alert(
    alert_1
)


incident = (
    incident_engine.process_alert(
        alert_2
    )
)


print(
    "[+] Incident created."
)


print(
    "    Status:",
    incident["status"]
)


print(
    "    Score:",
    incident["incident_score"]
)


# ============================================================
# VERIFY ACTIVE
# ============================================================

active = (
    incident_engine.get_active_incident(
        source_ip
    )
)


print()
print("[2] Checking active incident...")


if active:

    print(
        "[+] Incident is active."
    )

    print(
        "    Status:",
        active["status"]
    )

else:

    print(
        "❌ Incident is not active."
    )


# ============================================================
# WAIT FOR CORRELATION WINDOW
# ============================================================

print()
print(
    "[3] Waiting 3 seconds for the "
    "2-second correlation window..."
)


time.sleep(
    3
)


# ============================================================
# CHECK EXPIRATION
# ============================================================

print()
print(
    "[4] Checking expired incidents..."
)


resolved_incidents = (
    incident_engine
    .check_expired_incidents()
)


print(
    "[+] Resolved incidents:",
    len(resolved_incidents)
)


# ============================================================
# VERIFY RESOLUTION
# ============================================================

active_after = (
    incident_engine.get_active_incident(
        source_ip
    )
)


print()
print("-" * 70)
print("FINAL STATE")
print("-" * 70)


if resolved_incidents:

    resolved = (
        resolved_incidents[0]
    )

    print(
        "Resolved status:",
        resolved["status"]
    )

    print(
        "Resolved action:",
        resolved["action"]
    )

else:

    print(
        "No incident was resolved."
    )


print(
    "Active incident:",
    active_after
)


# ============================================================
# FINAL TEST
# ============================================================

print()
print("=" * 70)


if (
    resolved_incidents
    and resolved_incidents[0]["status"] == "RESOLVED"
    and active_after is None
):

    print(
        "✅ AUTOMATIC INCIDENT RESOLUTION PASSED"
    )

else:

    print(
        "❌ AUTOMATIC INCIDENT RESOLUTION FAILED"
    )


print("=" * 70)

