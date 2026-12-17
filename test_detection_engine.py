from detection.engine import DetectionEngine


# ============================================================
# CREATE ENGINE
# ============================================================

engine = DetectionEngine()


# ============================================================
# GENERATE DNS EVENTS
# ============================================================

for i in range(20):

    event = {

        "protocol": "DNS",

        "dns": {

            "source_ip": "192.168.44.128",

            "dns_server": "192.168.44.2",

            "domain": f"engine-test-{i}.example",

            "query_type": "A"
        }
    }


    alerts = engine.process(
        event
    )


    if alerts:

        print()
        print("=" * 60)
        print(
            f"Event {i + 1} generated "
            f"{len(alerts)} alert(s)"
        )
        print("=" * 60)


        for alert in alerts:

            print(
                f"🚨 {alert['type']} "
                f"[{alert['severity']}]"
            )

            print(
                f"   {alert['description']}"
            )
