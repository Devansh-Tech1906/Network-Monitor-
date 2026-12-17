from detection.domain_intelligence import (
    get_domain_features
)

from detection.domain_scoring import (
    calculate_domain_score
)


# ============================================================
# TEST DOMAINS
# ============================================================

domains = [

    "google.com",

    "github.com",

    "mail.google.com",

    "abc123.com",

    "x8k29f7q91m2z8.example.com",

    "xQ7mK29pL8zR4.example.com",

    "a8.x29.k91.random-example.com"
]


# ============================================================
# ANALYZE
# ============================================================

for domain in domains:

    features = get_domain_features(
        domain
    )


    scores = calculate_domain_score(
        features
    )


    print()

    print(
        "=" * 70
    )

    print(
        f"Domain: {domain}"
    )

    print()

    print(
        f"Length        : "
        f"{features['length']}"
    )

    print(
        f"Numeric Ratio : "
        f"{features['numeric_ratio']:.2%}"
    )

    print(
        f"Label Count   : "
        f"{features['label_count']}"
    )

    print(
        f"Entropy       : "
        f"{features['entropy']:.4f}"
    )

    print()

    print(
        f"Length Score  : "
        f"{scores['length_score']}"
    )

    print(
        f"Numeric Score : "
        f"{scores['numeric_score']}"
    )

    print(
        f"Label Score   : "
        f"{scores['label_score']}"
    )

    print(
        f"Entropy Score : "
        f"{scores['entropy_score']}"
    )

    print()

    print(
        f"🔥 TOTAL SCORE: "
        f"{scores['score']}/100"
    )

    print(
        "=" * 70
    )
