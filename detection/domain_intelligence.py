# ============================================================
# DOMAIN INTELLIGENCE
# ============================================================


def get_domain_length(domain):
    """
    Return the total number of characters in a domain.
    """

    if not domain:

        return 0

    return len(domain)


# ============================================================
# NUMERIC CHARACTER RATIO
# ============================================================

def get_numeric_ratio(domain):
    """
    Return the percentage of characters in the domain
    that are numeric.

    Example:

        abc123.com

    3 numeric characters
    / 10 total characters
    = 30%
    """

    if not domain:

        return 0.0


    # --------------------------------------------------------
    # Count numeric characters
    # --------------------------------------------------------

    numeric_count = sum(
        character.isdigit()
        for character in domain
    )


    # --------------------------------------------------------
    # Calculate ratio
    # --------------------------------------------------------

    ratio = (
        numeric_count
        / len(domain)
    )


    return ratio

# ============================================================
# DOMAIN LABEL COUNT
# ============================================================

def get_label_count(domain):
    """
    Return the number of labels in a domain.

    Example:

        google.com
        → 2

        mail.google.com
        → 3

        a.b.c.example.com
        → 5
    """

    if not domain:

        return 0

    # --------------------------------------------------------
    # Remove accidental leading/trailing dots
    # --------------------------------------------------------

    domain = domain.strip(".")

    if not domain:

        return 0

    # --------------------------------------------------------
    # Split domain into labels
    # --------------------------------------------------------

    labels = domain.split(".")

    return len(labels)

# ============================================================
# SHANNON ENTROPY
# ============================================================

def get_entropy(domain):
    """
    Calculate Shannon entropy of a domain.

    Higher entropy generally means the characters
    are more varied in their distribution.

    Returns:
        float
    """

    if not domain:

        return 0.0


    # --------------------------------------------------------
    # Count character frequency
    # --------------------------------------------------------

    character_counts = {}

    for character in domain:

        character_counts[character] = (
            character_counts.get(
                character,
                0
            ) + 1
        )


    # --------------------------------------------------------
    # Total number of characters
    # --------------------------------------------------------

    total_characters = len(
        domain
    )


    # --------------------------------------------------------
    # Calculate Shannon entropy
    # --------------------------------------------------------

    entropy = 0.0


    for count in character_counts.values():

        probability = (
            count
            / total_characters
        )


        entropy -= (
            probability
            * __import__("math").log2(
                probability
            )
        )


    return entropy

# ============================================================
# DOMAIN FEATURE EXTRACTION
# ============================================================

def get_domain_features(domain):
    """
    Extract all currently supported domain features.

    Returns a dictionary containing:

        length
        numeric_ratio
        label_count
        entropy
    """

    if not domain:

        return {
            "length": 0,
            "numeric_ratio": 0.0,
            "label_count": 0,
            "entropy": 0.0
        }


    # --------------------------------------------------------
    # Extract individual features
    # --------------------------------------------------------

    length = get_domain_length(
        domain
    )

    numeric_ratio = get_numeric_ratio(
        domain
    )

    label_count = get_label_count(
        domain
    )

    entropy = get_entropy(
        domain
    )


    # --------------------------------------------------------
    # Return feature set
    # --------------------------------------------------------

    return {

        "length": length,

        "numeric_ratio": numeric_ratio,

        "label_count": label_count,

        "entropy": entropy
    }
