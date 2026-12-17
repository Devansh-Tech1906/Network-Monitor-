from detection.domain_intelligence import (
    get_domain_features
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

    "xQ7mK29pL8zR4.example.com"
]


# ============================================================
# ANALYZE DOMAINS
# ============================================================

for domain in domains:

    features = get_domain_features(
        domain
    )


    print()
    print(
        "=" * 60
    )

    print(
        f"Domain: {domain}"
    )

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

    print(
        "=" * 60
    )
