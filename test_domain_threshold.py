from detection.domain_scoring import (
    is_domain_anomalous
)


# ============================================================
# TEST SCORES
# ============================================================

test_scores = [
    0,
    15,
    29,
    30,
    45,
    59,
    60,
    70,
    85,
    100
]


# ============================================================
# TEST
# ============================================================

for score in test_scores:

    result = is_domain_anomalous(
        score
    )


    if result:

        status = "🚨 ANOMALOUS"

    else:

        status = "✅ BELOW THRESHOLD"


    print(
        f"Score: {score:3}/100 → {status}"
    )
