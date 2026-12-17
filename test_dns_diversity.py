from detection.dns_monitor import DNSMonitor


# ============================================================
# CREATE DNS MONITOR
# ============================================================

monitor = DNSMonitor(
    window=10,
    threshold=50,
    unique_domain_threshold=5
)


# ============================================================
# GENERATE UNIQUE DOMAINS
# ============================================================

print(
    "[*] Generating DNS queries..."
)


for i in range(5):

    event = {

        "protocol": "DNS",

        "dns": {

            "source_ip": "192.168.44.128",

            "dns_server": "192.168.44.2",

            "domain": f"unique-domain-{i}.example",

            "query_type": "A"
        }
    }


    alerts = monitor.process(
        event
    )


    print(
        f"Query {i + 1}:",
        event["dns"]["domain"]
    )


    for alert in alerts:

        print()
        print(
            "=" * 60
        )

        print(
            "🚨 DNS ALERT"
        )

        print(
            "=" * 60
        )

        print(
            f"Type           : "
            f"{alert['type']}"
        )

        print(
            f"Severity       : "
            f"{alert['severity']}"
        )

        print(
            f"Source         : "
            f"{alert['source_ip']}"
        )

        print(
            f"DNS Server     : "
            f"{alert['destination_ip']}"
        )

        print(
            f"Queries        : "
            f"{alert['query_count']}"
        )

        print(
            f"Unique Domains : "
            f"{alert['unique_domains']}"
        )

        print(
            f"Window         : "
            f"{alert['window']} seconds"
        )

        print(
            f"Description    : "
            f"{alert['description']}"
        )

        print(
            "=" * 60
        )
