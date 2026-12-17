from detection.arp_monitor import ARPMonitor


# ============================================================
# TEST ARP ANOMALY DETECTOR
# ============================================================

monitor = ARPMonitor()


# ============================================================
# EVENT 1 — NORMAL BASELINE
# ============================================================

normal_event = {
    "protocol": "ARP",
    "source_ip": "192.168.44.1",
    "source_mac": "aa:bb:cc:dd:ee:ff"
}


print("[1] Learning normal ARP mapping...")

alert = monitor.process(
    normal_event
)

print("Alert:", alert)


# ============================================================
# EVENT 2 — SAME IP + SAME MAC
# ============================================================

normal_event_2 = {
    "protocol": "ARP",
    "source_ip": "192.168.44.1",
    "source_mac": "aa:bb:cc:dd:ee:ff"
}


print()
print("[2] Sending same mapping...")

alert = monitor.process(
    normal_event_2
)

print("Alert:", alert)


# ============================================================
# EVENT 3 — SAME IP + DIFFERENT MAC
# ============================================================

suspicious_event = {
    "protocol": "ARP",
    "source_ip": "192.168.44.1",
    "source_mac": "11:22:33:44:55:66"
}


print()
print("[3] Simulating MAC address change...")

alert = monitor.process(
    suspicious_event
)


# ============================================================
# RESULT
# ============================================================

if alert:

    print()
    print("=" * 60)
    print("🚨 ARP ANOMALY DETECTED")
    print("=" * 60)

    print(
        f"Type       : {alert['type']}"
    )

    print(
        f"Severity   : {alert['severity']}"
    )

    print(
        f"IP         : {alert['source_ip']}"
    )

    print(
        f"Old MAC    : {alert['old_mac']}"
    )

    print(
        f"New MAC    : {alert['new_mac']}"
    )

    print(
        f"Description: {alert['description']}"
    )

    print("=" * 60)

else:

    print(
        "❌ No alert generated"
    )
