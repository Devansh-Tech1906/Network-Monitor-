from detection.dns_monitor import DNSMonitor


# ============================================================
# CREATE MONITOR
# ============================================================

monitor = DNSMonitor(
    window=10,
    threshold=100,
    unique_domain_threshold=100
)


# ============================================================
# TEST DOMAINS
# ============================================================

domains = [

    "google.com",

    "github.com",

    "x8k29f7q91m2z8.example.com",

    "xQ7mK29pL8zR4.example.com",

    "a8k29f7q91m2z8x9.example.com"
]


# ============================================================
# PROCESS EVENTS
# ============================================================

for domain in domains:

    event = {

        "protocol": "DNS",

        "dns": {

            "source_ip": "192.168.44.128",

            "dns_server": "192.168.44.2",

            "domain": domain,

            "query_type": "A"
        }
    }


    alerts = monitor.process(
        event
    )


    print()

    print(
        f"Domain: {domain}"
    )


    for alert in alerts:

        print(
            "🚨 ALERT"
        )

        print(
            f"Type     : {alert['type']}"
        )

        print(
            f"Severity : {alert['severity']}"
        )

        print(
            f"Domain   : {alert.get('domain')}"
        )

        print(
            f"Score    : {alert.get('score')}/100"
        )

        print(
            f"Reason   : {alert['description']}"
        )
