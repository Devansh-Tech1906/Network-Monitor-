from detection.correlation_engine import (
    CorrelationEngine
)

from detection.incident_engine import (
    IncidentEngine
)

from storage.database import (
    initialize_database,
    save_incident,
    resolve_incident as resolve_database_incident
)

from storage.database import (
    get_connection
)


# ============================================================
# SETUP
# ============================================================

initialize_database()


correlation_engine = (
    CorrelationEngine()
)


incident_engine = (
    IncidentEngine(
        correlation_engine
    )
)


source_ip = (
    "10.20.30.40"
)


destination_ip = (
    "10.20.30.1"
)


# ============================================================
# ALERTS
# ============================================================

alert_1 = {

    "timestamp":
        "2026-09-01T13:00:00.000",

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
        "2026-09-01T13:00:01.000",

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
print("INCIDENT LIFECYCLE INTEGRATION TEST")
print("=" * 70)


print()
print("[1] Processing first alert...")


incident_1 = (
    incident_engine.process_alert(
        alert_1
    )
)


print(
    "Incident:",
    incident_1
)


print()
print("[2] Processing second alert...")


incident_2 = (
    incident_engine.process_alert(
        alert_2
    )
)


print(
    "Incident:",
    incident_2
)


# ============================================================
# VERIFY ACTIVE INCIDENT
# ============================================================

print()
print("-" * 70)
print("ACTIVE INCIDENT")
print("-" * 70)


active = (
    incident_engine.get_active_incident(
        source_ip
    )
)


if active:

    print(
        "Source     :",
        active["source_ip"]
    )

    print(
        "Status     :",
        active["status"]
    )

    print(
        "Score      :",
        active["incident_score"]
    )

    print(
        "Alert Count:",
        active["alert_count"]
    )

else:

    print(
        "❌ No active incident found."
    )


# ============================================================
# SAVE ACTIVE INCIDENT
# ============================================================

print()
print("[3] Saving active incident to database...")


save_incident(
    active
)


print(
    "[+] Incident saved."
)


# ============================================================
# RESOLVE IN INCIDENT ENGINE
# ============================================================

print()
print("[4] Resolving incident in IncidentEngine...")


resolved = (
    incident_engine.resolve_incident(
        source_ip
    )
)


if resolved:

    print(
        "[+] IncidentEngine resolved incident."
    )

    print(
        "Status:",
        resolved["status"]
    )

    print(
        "Action:",
        resolved["action"]
    )

else:

    print(
        "❌ IncidentEngine could not resolve incident."
    )


# ============================================================
# RESOLVE IN DATABASE
# ============================================================

print()
print("[5] Resolving incident in SQLite...")


database_resolved = (
    resolve_database_incident(
        source_ip
    )
)


if database_resolved:

    print(
        "[+] SQLite incident resolved."
    )

else:

    print(
        "❌ SQLite incident could not be resolved."
    )


# ============================================================
# VERIFY MEMORY
# ============================================================

print()
print("-" * 70)
print("MEMORY CHECK")
print("-" * 70)


active_after = (
    incident_engine.get_active_incident(
        source_ip
    )
)


print(
    "Active incident:",
    active_after
)


# ============================================================
# VERIFY DATABASE
# ============================================================

print()
print("-" * 70)
print("DATABASE CHECK")
print("-" * 70)


connection = get_connection()
cursor = connection.cursor()


cursor.execute("""
    SELECT
        id,
        source_ip,
        severity,
        incident_score,
        alert_count,
        detection_types,
        status

    FROM incidents

    WHERE source_ip = ?

    ORDER BY id DESC

    LIMIT 1

""", (
    source_ip,
))


row = cursor.fetchone()


connection.close()


if row:

    print(
        "Incident ID    :",
        row[0]
    )

    print(
        "Source         :",
        row[1]
    )

    print(
        "Severity       :",
        row[2]
    )

    print(
        "Score          :",
        row[3]
    )

    print(
        "Alert Count    :",
        row[4]
    )

    print(
        "Detections     :",
        row[5]
    )

    print(
        "Database Status:",
        row[6]
    )

else:

    print(
        "❌ Incident not found in database."
    )


# ============================================================
# FINAL VERIFICATION
# ============================================================

print()
print("=" * 70)


if (
    resolved
    and resolved["status"] == "RESOLVED"
    and active_after is None
    and database_resolved
    and row
    and row[6] == "RESOLVED"
):

    print(
        "✅ INCIDENT LIFECYCLE INTEGRATION PASSED"
    )

else:

    print(
        "❌ INCIDENT LIFECYCLE INTEGRATION FAILED"
    )


print("=" * 70)
