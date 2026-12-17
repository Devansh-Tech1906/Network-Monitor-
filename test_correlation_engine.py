from detection.correlation_engine import (
    CorrelationEngine
)


# ============================================================
# CREATE ENGINE
# ============================================================

engine = CorrelationEngine(
    window=60
)


# ============================================================
# TEST ALERTS
# ============================================================

alerts = [

    {
        "type": "PORT_SCAN",
        "severity": "HIGH",
        "source_ip": "192.168.44.128"
    },

    {
        "type": "DNS_QUERY_BURST",
        "severity": "MEDIUM",
        "source_ip": "192.168.44.128"
    },

    {
        "type": "DNS_DOMAIN_ANOMALY",
        "severity": "MEDIUM",
        "source_ip": "192.168.44.128"
    }
]


# ============================================================
# ADD ALERTS
# ============================================================

for alert in alerts:

    related = engine.add_alert(
        alert
    )


    print()
    print(
        f"Added: {alert['type']}"
    )

    print(
        f"Related alerts: {len(related)}"
    )

    print(
        "Types:",
        engine.get_alert_types(
            alert["source_ip"]
        )
    )


# ============================================================
# FINAL RESULT
# ============================================================

source_ip = "192.168.44.128"

print()
print(
    "=" * 60
)

print(
    "CORRELATION RESULT"
)

print(
    "=" * 60
)

print(
    f"Source IP    : {source_ip}"
)

print(
    f"Alert Count  : "
    f"{engine.get_alert_count(source_ip)}"
)

print(
    "Alert Types  :",
    engine.get_alert_types(
        source_ip
    )
)

print(
    "=" * 60
)
