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

incident_engine = (
    IncidentEngine(
        correlation_engine
    )
)


# ============================================================
# TEST SOURCE
# ============================================================

source_ip = "192.168.44.128"


# ============================================================
# TEST ALERTS
# ============================================================

alerts = [

    {
        "timestamp":
            "2026-09-01T10:00:00.000",

        "type":
            "PORT_SCAN",

        "severity":
            "HIGH",

        "source_ip":
            source_ip,

        "destination_ip":
            "192.168.44.1",

        "description":
            "Port scan detected."
    },


    {
        "timestamp":
            "2026-09-01T10:00:05.000",

        "type":
            "DNS_QUERY_BURST",

        "severity":
            "MEDIUM",

        "source_ip":
            source_ip,

        "destination_ip":
            "192.168.44.2",

        "description":
            "DNS query burst detected."
    },


    {
        "timestamp":
            "2026-09-01T10:00:10.000",

        "type":
            "DNS_DOMAIN_ANOMALY",

        "severity":
            "MEDIUM",

        "source_ip":
            source_ip,

        "destination_ip":
            "192.168.44.2",

        "description":
            "Suspicious DNS domain detected."
    }

]


# ============================================================
# PROCESS ALERTS
# ============================================================

for alert in alerts:

    incident = (
        incident_engine.process_alert(
            alert
        )
    )


    print()

    print(
        f"Processed: "
        f"{alert['type']}"
    )


    if incident:

        print()
        print(
            "🚨 INCIDENT GENERATED"
        )

        print(
            f"Source       : "
            f"{incident['source_ip']}"
        )

        print(
            f"Severity     : "
            f"{incident['severity']}"
        )

        print(
            f"Score        : "
            f"{incident['incident_score']}/100"
        )

        print(
            f"Alert Count  : "
            f"{incident['alert_count']}"
        )

        print(
            f"Detections   : "
            f"{incident['detection_types']}"
        )

        print(
            f"Breakdown    : "
            f"{incident['breakdown']}"
        )

        print(
            f"Description  : "
            f"{incident['description']}"
        )


# ============================================================
# FINAL RESULT
# ============================================================

print()

print(
    "=" * 65
)

print(
    "INCIDENT ENGINE TEST COMPLETE"
)

print(
    "=" * 65
)
