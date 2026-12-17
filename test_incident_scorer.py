from detection.incident_scorer import (
    IncidentScorer
)


# ============================================================
# CREATE SCORER
# ============================================================

scorer = IncidentScorer()


# ============================================================
# TEST CASE 1
# ============================================================

alerts_1 = [

    {
        "type": "PORT_SCAN",
        "severity": "HIGH",
        "source_ip": "192.168.44.128"
    }

]


result_1 = scorer.calculate_score(
    alerts_1
)


print()
print("=" * 60)
print("TEST 1 — SINGLE DETECTION")
print("=" * 60)

print(
    f"Score       : {result_1['score']}/100"
)

print(
    f"Risk Level  : {result_1['risk_level']}"
)

print(
    f"Alert Count : {result_1['alert_count']}"
)

print(
    f"Types       : {result_1['detection_types']}"
)


# ============================================================
# TEST CASE 2
# ============================================================

alerts_2 = [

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


result_2 = scorer.calculate_score(
    alerts_2
)


print()
print("=" * 60)
print("TEST 2 — MULTI-SIGNAL DETECTION")
print("=" * 60)

print(
    f"Score       : {result_2['score']}/100"
)

print(
    f"Risk Level  : {result_2['risk_level']}"
)

print(
    f"Alert Count : {result_2['alert_count']}"
)

print(
    f"Types       : {result_2['detection_types']}"
)

print(
    f"Breakdown   : {result_2['breakdown']}"
)


print()
print(
    scorer.describe(
        result_2
    )
)


# ============================================================
# TEST CASE 3
# ============================================================
#
# Many alerts of the SAME type should not repeatedly add
# the complete detection weight.
# ============================================================

alerts_3 = [

    {
        "type": "DNS_DOMAIN_ANOMALY",
        "severity": "MEDIUM",
        "source_ip": "192.168.44.128"
    },

    {
        "type": "DNS_DOMAIN_ANOMALY",
        "severity": "MEDIUM",
        "source_ip": "192.168.44.128"
    },

    {
        "type": "DNS_DOMAIN_ANOMALY",
        "severity": "MEDIUM",
        "source_ip": "192.168.44.128"
    },

    {
        "type": "DNS_DOMAIN_ANOMALY",
        "severity": "MEDIUM",
        "source_ip": "192.168.44.128"
    }

]


result_3 = scorer.calculate_score(
    alerts_3
)


print()
print("=" * 60)
print("TEST 3 — REPEATED SAME DETECTION")
print("=" * 60)

print(
    f"Score       : {result_3['score']}/100"
)

print(
    f"Risk Level  : {result_3['risk_level']}"
)

print(
    f"Alert Count : {result_3['alert_count']}"
)

print(
    f"Types       : {result_3['detection_types']}"
)

print(
    f"Breakdown   : {result_3['breakdown']}"
)


print()
print("=" * 60)
print("ALL TESTS COMPLETED")
print("=" * 60)
