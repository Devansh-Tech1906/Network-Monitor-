from storage.database import (
    initialize_database,
    save_incident,
    resolve_incident,
    get_connection
)


# ============================================================
# INITIALIZE
# ============================================================

initialize_database()


# ============================================================
# TEST DATA
# ============================================================

source_ip = "10.10.10.50"

incident = {

    "timestamp":
        "2026-09-01T12:30:00.000",

    "type":
        "SECURITY_INCIDENT",

    "severity":
        "HIGH",

    "source_ip":
        source_ip,

    "destination_ip":
        "10.10.10.1",

    "incident_score":
        75,

    "alert_count":
        3,

    "detection_types":
        [
            "DNS_DOMAIN_ANOMALY",
            "DNS_DIVERSITY",
            "DNS_QUERY_BURST"
        ],

    "breakdown":
        {
            "DNS_DOMAIN_ANOMALY": 15,
            "DNS_DIVERSITY": 20,
            "DNS_QUERY_BURST": 20
        },

    "description":
        "Test security incident.",

    "status":
        "ACTIVE"
}


# ============================================================
# SAVE INCIDENT
# ============================================================

print()
print("=" * 70)
print("DATABASE INCIDENT LIFECYCLE TEST")
print("=" * 70)

print()
print("[1] Saving test incident...")

save_incident(
    incident
)

print("[+] Incident saved.")


# ============================================================
# RESOLVE INCIDENT
# ============================================================

print()
print("[2] Resolving incident...")

resolved = resolve_incident(
    source_ip
)


if resolved:

    print(
        "[+] Incident resolved."
    )

    print(
        "    ID       :",
        resolved["id"]
    )

    print(
        "    Source   :",
        resolved["source_ip"]
    )

    print(
        "    Severity :",
        resolved["severity"]
    )

    print(
        "    Status   :",
        resolved["status"]
    )

else:

    print(
        "[-] Could not resolve incident."
    )


# ============================================================
# VERIFY DATABASE
# ============================================================

print()
print("[3] Checking SQLite...")

connection = get_connection()
cursor = connection.cursor()


cursor.execute("""
    SELECT
        id,
        source_ip,
        severity,
        incident_score,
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


# ============================================================
# RESULT
# ============================================================

print()

if (
    row
    and row[4] == "RESOLVED"
):

    print("=" * 70)

    print(
        "✅ DATABASE LIFECYCLE TEST PASSED"
    )

    print("=" * 70)

    print()
    print(
        "Incident ID :",
        row[0]
    )

    print(
        "Source      :",
        row[1]
    )

    print(
        "Severity    :",
        row[2]
    )

    print(
        "Score       :",
        row[3]
    )

    print(
        "Status      :",
        row[4]
    )

else:

    print("=" * 70)

    print(
        "❌ DATABASE LIFECYCLE TEST FAILED"
    )

    print("=" * 70)

