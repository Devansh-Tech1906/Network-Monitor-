from detection.dns_monitor import DNSMonitor


# ============================================================
# CREATE DETECTOR
# ============================================================

monitor = DNSMonitor(
    window=10,
    threshold=5
)


# ============================================================
# GENERATE NORMAL DNS ACTIVITY
# ============================================================

print("[1] Sending normal DNS activity...")

for i in range(4):

    event = {

        "protocol": "DNS",

        "dns": {

            "source_ip": "192.168.44.128",

            "dns_server": "192.168.44.2",

            "domain": f"normal{i}.example",

            "query_type": "A"
        }
    }

    alerts = monitor.process(
        event
    )

    print(
        f"Query {i + 1}:",
        alerts
    )


# ============================================================
# TRIGGER BURST
# ============================================================

print()
print("[2] Sending DNS burst...")

event = {

    "protocol": "DNS",

    "dns": {

        "source_ip": "192.168.44.128",

        "dns_server": "192.168.44.2",

        "domain": "suspicious-test.example",

        "query_type": "A"
    }
}


alerts = monitor.process(
    event
)


# ============================================================
# RESULT
# ============================================================

if alerts:

    for alert in alerts:

        print()
        print("=" * 60)
        print("🚨 DNS QUERY BURST DETECTED")
        print("=" * 60)

        print(
            f"Type           : {alert['type']}"
        )

        print(
            f"Severity       : {alert['severity']}"
        )

        print(
            f"Source         : {alert['source_ip']}"
        )

        print(
            f"DNS Server     : {alert['destination_ip']}"
        )

        print(
            f"Query Count    : {alert['query_count']}"
        )

        print(
            f"Unique Domains : {alert['unique_domains']}"
        )

        print(
            f"Window         : {alert['window']} seconds"
        )

        print(
            f"Description    : {alert['description']}"
        )

        print("=" * 60)

else:

    print(
        "❌ No alert generated"
    )
