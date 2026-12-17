# ============================================================
# DOMAIN ANOMALY SCORING
# ============================================================


# ============================================================
# CONFIGURATION
# ============================================================

# Maximum points contributed by each feature.

MAX_LENGTH_SCORE = 25

MAX_NUMERIC_SCORE = 25

MAX_LABEL_SCORE = 20

MAX_ENTROPY_SCORE = 30

# ============================================================
# ANOMALY THRESHOLD
# ============================================================

DOMAIN_ANOMALY_THRESHOLD = 60

# ============================================================
# LENGTH SCORE
# ============================================================

def score_length(length):
    """
    Calculate an anomaly score based on domain length.

    Longer domains receive a higher score.

    Returns:
        0 - 25
    """

    if length <= 15:

        return 0


    if length <= 25:

        return 8


    if length <= 35:

        return 16


    return MAX_LENGTH_SCORE


# ============================================================
# NUMERIC RATIO SCORE
# ============================================================

def score_numeric_ratio(numeric_ratio):
    """
    Calculate an anomaly score based on the percentage
    of numeric characters.

    Returns:
        0 - 25
    """

    if numeric_ratio <= 0.05:

        return 0


    if numeric_ratio <= 0.15:

        return 8


    if numeric_ratio <= 0.30:

        return 16


    return MAX_NUMERIC_SCORE


# ============================================================
# LABEL COUNT SCORE
# ============================================================

def score_label_count(label_count):
    """
    Calculate an anomaly score based on the number
    of labels in a domain.

    Returns:
        0 - 20
    """

    if label_count <= 2:

        return 0


    if label_count == 3:

        return 7


    if label_count == 4:

        return 14


    return MAX_LABEL_SCORE


# ============================================================
# ENTROPY SCORE
# ============================================================

def score_entropy(entropy):
    """
    Calculate an anomaly score based on Shannon entropy.

    Higher entropy receives a higher score.

    Returns:
        0 - 30
    """

    if entropy < 2.5:

        return 0


    if entropy < 3.0:

        return 8


    if entropy < 3.5:

        return 16


    if entropy < 4.0:

        return 24


    return MAX_ENTROPY_SCORE


# ============================================================
# DOMAIN ANOMALY SCORE
# ============================================================

def calculate_domain_score(features):
    """
    Calculate the overall domain anomaly score.

    Input:

        {
            "length": int,
            "numeric_ratio": float,
            "label_count": int,
            "entropy": float
        }

    Returns:

        {
            "score": int,
            "length_score": int,
            "numeric_score": int,
            "label_score": int,
            "entropy_score": int
        }
    """

    if not features:

        return {
            "score": 0,
            "length_score": 0,
            "numeric_score": 0,
            "label_score": 0,
            "entropy_score": 0
        }


    # --------------------------------------------------------
    # Extract features
    # --------------------------------------------------------

    length = features.get(
        "length",
        0
    )

    numeric_ratio = features.get(
        "numeric_ratio",
        0.0
    )

    label_count = features.get(
        "label_count",
        0
    )

    entropy = features.get(
        "entropy",
        0.0
    )


    # --------------------------------------------------------
    # Calculate individual scores
    # --------------------------------------------------------

    length_score = score_length(
        length
    )

    numeric_score = score_numeric_ratio(
        numeric_ratio
    )

    label_score = score_label_count(
        label_count
    )

    entropy_score = score_entropy(
        entropy
    )


    # --------------------------------------------------------
    # Calculate total
    # --------------------------------------------------------

    total_score = (
        length_score
        + numeric_score
        + label_score
        + entropy_score
    )


    # --------------------------------------------------------
    # Safety clamp
    # --------------------------------------------------------

    total_score = max(
        0,
        min(
            100,
            total_score
        )
    )


    # --------------------------------------------------------
    # Return complete scoring result
    # --------------------------------------------------------

    return {

        "score": total_score,

        "length_score": length_score,

        "numeric_score": numeric_score,

        "label_score": label_score,

        "entropy_score": entropy_score
    }

# ============================================================
# DOMAIN ANOMALY CHECK
# ============================================================

def is_domain_anomalous(
    score,
    threshold=DOMAIN_ANOMALY_THRESHOLD
):
    """
    Determine whether a domain's anomaly score
    reaches the configured threshold.

    This does NOT mean the domain is malicious.
    It only means that the domain is unusual according
    to our current heuristic model.
    """

    return score >= threshold

