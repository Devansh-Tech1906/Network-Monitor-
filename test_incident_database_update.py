from storage.database import (
    initialize_database,
    save_incident,
    get_connection
)


# ============================================================
# INITIALIZE
# ============================================================

initialize_database()


# ============================================================
# UNIQUE TEST SOURCE
# ============================================================

source_ip = "10.99.99.99"


# ============================================================
# INCIDENT 1
# ============================================================

incident_1 = {

    "timestamp":
        "2026-09-01T13:00:00.000",

    "type":
        "SECURITY_INCIDENT",

    "severity":
        "MEDIUM",

    "source_ip":
        source_ip,

    "destination_ip":
        "10.99.99.1",

    "incident_score":
        45,

    "alert_count":
        2,

    "detection_types": [

        "DNS_DOMAIN_ANOMALY",

        "DNS_DIVERSITY"

    ],

    "description":
        "Initial correlated incident.",

    "status":
        "NEW"
}


# ============================================================
# SAVE FIRST INCIDENT
# ============================================================

save_incident(
    incident_1
)


# ============================================================
# INCIDENT UPDATE
# ============================================================

incident_2 = {

    "timestamp":
        "2026-09-01T13:00:05.000",

    "type":
        "SECURITY_INCIDENT",

    "severity":
        "HIGH",

    "source_ip":
        source_ip,

    "destination_ip":
        "10.99.99.1",

    "incident_score":
        75,

    "alert_count":
        3,

    "detection_types": [

        "DNS_DIVERSITY",

        "DNS_DOMAIN_ANOMALY",

        "DNS_QUERY_BURST"

    ],

    "description":
        "Incident escalated after DNS burst detection.",

    "status":
        "NEW"
}


# ============================================================
# SAVE UPDATE
# ============================================================

save_incident(
    incident_2
)


# ============================================================
# VERIFY
# ============================================================

connection = get_connection()

cursor = connection.cursor()


cursor.execute("""
    SELECT
        id,
        severity,
        incident_score,
        alert_count,
        detection_types,
        status

    FROM incidents

    WHERE source_ip = ?

    ORDER BY id
""", (
    source_ip,
))


rows = cursor.fetchall()

connection.close()


# ============================================================
# DISPLAY
# ============================================================

print()
print("=" * 70)
print("INCIDENT DATABASE UPDATE TEST")
print("=" * 70)

print(
    f"Rows for test source: {len(rows)}"
)

print()


for row in rows:

    print(
        f"ID             : {row[0]}"
    )

    print(
        f"Severity       : {row[1]}"
    )

    print(
        f"Score          : {row[2]}"
    )

    print(
        f"Alert Count    : {row[3]}"
    )

    print(
        f"Detection Types: {row[4]}"
    )

    print(
        f"Status         : {row[5]}"
    )

    print(
        "-" * 70
    )


# ============================================================
# RESULT
# ============================================================

if len(rows) == 1:

    row = rows[0]

    if (
        row[1] == "HIGH"
        and row[2] == 75
        and row[3] == 3
    ):

        print(
            "✅ INCIDENT UPDATE TEST PASSED"
        )

    else:

        print(
            "❌ Incident exists but values "
            "were not updated correctly."
        )

else:

    print(
        "❌ TEST FAILED: Multiple incident rows created."
    )


print("=" * 70)
