from detection.dns_monitor import DNSMonitor


# ============================================================
# CREATE MONITOR
# ============================================================

monitor = DNSMonitor(
    window=10,
    threshold=5,
    unique_domain_threshold=3
)


# ============================================================
# GENERATE DNS EVENTS
# ============================================================

for i in range(5):

    event = {

        "protocol": "DNS",

        "dns": {

            "source_ip": "192.168.44.128",

            "dns_server": "192.168.44.2",

            "domain": f"test-{i}.example",

            "query_type": "A"
        }
    }


    alerts = monitor.process(
        event
    )


    print(
        f"Query {i + 1} → "
        f"{len(alerts)} alert(s)"
    )


    # --------------------------------------------------------
    # Display alerts
    # --------------------------------------------------------

    for alert in alerts:

        print(
            f"   🚨 {alert['type']} "
            f"[{alert['severity']}]"
        )


# ============================================================
# FINAL RESULT
# ============================================================

print()
print("=" * 60)
print("Multi-alert test complete")
print("=" * 60)
