from collections import Counter


# ============================================================
# INCIDENT SCORING CONFIGURATION
# ============================================================

DETECTION_WEIGHTS = {

    "SYN_FLOOD": 45,

    "PORT_SCAN": 40,

    "ARP_ANOMALY": 35,

    "NETWORK_SWEEP": 30,

    "DNS_QUERY_BURST": 20,

    "DNS_DIVERSITY": 20,

    "DNS_DOMAIN_ANOMALY": 15,

}


# ============================================================
# INCIDENT LEVELS
# ============================================================

def get_risk_level(score):

    if score >= 80:
        return "CRITICAL"

    if score >= 60:
        return "HIGH"

    if score >= 30:
        return "MEDIUM"

    return "LOW"


# ============================================================
# INCIDENT SCORER
# ============================================================

class IncidentScorer:

    def __init__(
        self,
        detection_weights=None
    ):
        """
        Calculate an incident risk score from correlated alerts.

        Each detection type contributes a weighted amount.

        Multiple alerts of the same detection type do NOT
        repeatedly add the full weight. This prevents a DNS
        burst containing many anomalous domains from unfairly
        dominating the incident score.
        """

        self.detection_weights = (
            detection_weights
            or DETECTION_WEIGHTS.copy()
        )


    # ========================================================
    # CALCULATE SCORE
    # ========================================================

    def calculate_score(
        self,
        alerts
    ):
        """
        Calculate an incident score from a list of alerts.

        Returns:

            {
                "score": 75,
                "risk_level": "HIGH",
                "alert_count": 3,
                "detection_types": [...]
            }
        """

        if not alerts:

            return {

                "score": 0,

                "risk_level": "LOW",

                "alert_count": 0,

                "detection_types": [],

                "breakdown": {}

            }


        # ----------------------------------------------------
        # Get unique detection types
        # ----------------------------------------------------

        detection_types = set()


        for alert in alerts:

            alert_type = alert.get(
                "type"
            )

            if alert_type:

                detection_types.add(
                    alert_type
                )


        # ----------------------------------------------------
        # Calculate weighted score
        # ----------------------------------------------------

        breakdown = {}

        score = 0


        for alert_type in detection_types:

            weight = self.detection_weights.get(
                alert_type,
                5
            )

            breakdown[
                alert_type
            ] = weight

            score += weight


        # ----------------------------------------------------
        # Diversity bonus
        #
        # Multiple DIFFERENT detection types indicate a
        # stronger multi-signal incident.
        # ----------------------------------------------------

        if len(detection_types) >= 2:

            score += 10


        if len(detection_types) >= 3:

            score += 10


        if len(detection_types) >= 4:

            score += 10


        # ----------------------------------------------------
        # Cap score
        # ----------------------------------------------------

        score = min(
            score,
            100
        )


        # ----------------------------------------------------
        # Determine risk level
        # ----------------------------------------------------

        risk_level = get_risk_level(
            score
        )


        # ----------------------------------------------------
        # Return result
        # ----------------------------------------------------

        return {

            "score": score,

            "risk_level": risk_level,

            "alert_count": len(
                alerts
            ),

            "detection_types": sorted(
                detection_types
            ),

            "breakdown": breakdown

        }


    # ========================================================
    # HUMAN-READABLE DESCRIPTION
    # ========================================================

    def describe(
        self,
        result
    ):
        """
        Generate a human-readable explanation of the
        incident score.
        """

        detection_types = (
            result.get(
                "detection_types",
                []
            )
        )


        score = result.get(
            "score",
            0
        )


        risk_level = result.get(
            "risk_level",
            "LOW"
        )


        alert_count = result.get(
            "alert_count",
            0
        )


        if detection_types:

            detections = ", ".join(
                detection_types
            )

        else:

            detections = "None"


        return (
            f"{alert_count} related alerts detected "
            f"across {len(detection_types)} detection "
            f"type(s): {detections}. "
            f"Incident score={score}/100, "
            f"risk={risk_level}."
        )
