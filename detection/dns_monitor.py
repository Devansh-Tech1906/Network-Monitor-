import time
from collections import defaultdict, deque
from datetime import datetime

from detection.domain_intelligence import (
    get_domain_features
)

from detection.domain_scoring import (
    calculate_domain_score,
    is_domain_anomalous
)


# ============================================================
# CONFIGURATION
# ============================================================

DNS_QUERY_WINDOW = 10

DNS_QUERY_THRESHOLD = 20

DNS_UNIQUE_DOMAIN_THRESHOLD = 10


# ============================================================
# DNS MONITOR
# ============================================================

class DNSMonitor:

    def __init__(
        self,
        window=DNS_QUERY_WINDOW,
        threshold=DNS_QUERY_THRESHOLD,
        unique_domain_threshold=DNS_UNIQUE_DOMAIN_THRESHOLD
    ):

        self.window = window

        self.threshold = threshold

        self.unique_domain_threshold = (
            unique_domain_threshold
        )


        # ----------------------------------------------------
        # DNS activity per source IP
        #
        # Each entry contains:
        #
        # timestamp
        # domain
        # domain_features
        # domain_score
        # ----------------------------------------------------

        self.activity = defaultdict(
            deque
        )


        # ----------------------------------------------------
        # Alert state
        # ----------------------------------------------------

        self.burst_alerted = set()

        self.diversity_alerted = set()


        # ----------------------------------------------------
        # Domains that already generated an anomaly alert.
        #
        # Key:
        #
        # (source_ip, domain)
        # ----------------------------------------------------

        self.domain_anomaly_alerted = set()


    # ========================================================
    # PROCESS DNS EVENT
    # ========================================================

    def process(self, event):

        # ----------------------------------------------------
        # Only process DNS events.
        # ----------------------------------------------------

        if event.get("protocol") != "DNS":

            return []


        # ----------------------------------------------------
        # Extract DNS data.
        # ----------------------------------------------------

        dns_data = event.get(
            "dns"
        )


        if not dns_data:

            return []


        # ----------------------------------------------------
        # Extract fields.
        # ----------------------------------------------------

        source_ip = dns_data.get(
            "source_ip"
        )

        dns_server = dns_data.get(
            "dns_server"
        )

        domain = dns_data.get(
            "domain"
        )


        # ----------------------------------------------------
        # Validate.
        # ----------------------------------------------------

        if not source_ip:

            return []


        if not domain:

            return []


        # ====================================================
        # DOMAIN INTELLIGENCE
        # ====================================================

        domain_features = get_domain_features(
            domain
        )


        # ====================================================
        # DOMAIN ANOMALY SCORE
        # ====================================================

        domain_score = calculate_domain_score(
            domain_features
        )


        score = domain_score.get(
            "score",
            0
        )


        # ----------------------------------------------------
        # Live DNS intelligence display.
        # ----------------------------------------------------

        print(
            f"[DNS INTEL] "
            f"{domain} | "
            f"Length={domain_features['length']} | "
            f"Numeric={domain_features['numeric_ratio']:.2%} | "
            f"Labels={domain_features['label_count']} | "
            f"Entropy={domain_features['entropy']:.4f} | "
            f"Score={score}/100"
        )


        # ====================================================
        # CURRENT TIME
        # ====================================================

        current_time = time.time()


        # ====================================================
        # GET SOURCE ACTIVITY
        # ====================================================

        activity = self.activity[
            source_ip
        ]


        # ====================================================
        # STORE DNS QUERY
        # ====================================================

        activity.append(
            (
                current_time,
                domain,
                domain_features,
                domain_score
            )
        )


        # ====================================================
        # REMOVE OLD QUERIES
        # ====================================================

        cutoff = (
            current_time
            - self.window
        )


        while activity:

            (
                timestamp,
                old_domain,
                old_features,
                old_score
            ) = activity[0]


            if timestamp >= cutoff:

                break


            activity.popleft()


        # ====================================================
        # QUERY COUNT
        # ====================================================

        query_count = len(
            activity
        )


        # ====================================================
        # UNIQUE DOMAINS
        # ====================================================

        unique_domains = {

            current_domain

            for (
                timestamp,
                current_domain,
                features,
                score_data
            ) in activity
        }


        unique_domain_count = len(
            unique_domains
        )


        # ====================================================
        # STORE ALERTS
        # ====================================================

        alerts = []


        # ====================================================
        # DNS DOMAIN ANOMALY
        # ====================================================

        if is_domain_anomalous(
            score
        ):

            alert_key = (
                source_ip,
                domain
            )


            # ------------------------------------------------
            # Prevent duplicate alerts for the same
            # source/domain combination.
            # ------------------------------------------------

            if alert_key not in (
                self.domain_anomaly_alerted
            ):

                self.domain_anomaly_alerted.add(
                    alert_key
                )


                alerts.append({

                    "timestamp": datetime.now().isoformat(
                        timespec="milliseconds"
                    ),

                    "type": "DNS_DOMAIN_ANOMALY",

                    "severity": "MEDIUM",

                    "source_ip": source_ip,

                    "destination_ip": dns_server,

                    "domain": domain,

                    "score": score,

                    "domain_features": domain_features,

                    "query_count": query_count,

                    "unique_domains": unique_domain_count,

                    "window": self.window,

                    "description": (
                        f"Domain {domain} generated an "
                        f"anomaly score of {score}/100. "
                        f"Length={domain_features['length']}, "
                        f"Numeric Ratio="
                        f"{domain_features['numeric_ratio']:.2%}, "
                        f"Labels="
                        f"{domain_features['label_count']}, "
                        f"Entropy="
                        f"{domain_features['entropy']:.4f}."
                    )
                })


        # ====================================================
        # DNS QUERY BURST
        # ====================================================

        if query_count >= self.threshold:

            if source_ip not in self.burst_alerted:

                self.burst_alerted.add(
                    source_ip
                )


                alerts.append({

                    "timestamp": datetime.now().isoformat(
                        timespec="milliseconds"
                    ),

                    "type": "DNS_QUERY_BURST",

                    "severity": "MEDIUM",

                    "source_ip": source_ip,

                    "destination_ip": dns_server,

                    "description": (
                        f"High DNS query activity from "
                        f"{source_ip}: "
                        f"{query_count} queries across "
                        f"{unique_domain_count} unique "
                        f"domains within "
                        f"{self.window} seconds."
                    ),

                    "query_count": query_count,

                    "unique_domains": unique_domain_count,

                    "window": self.window
                })


        # ====================================================
        # DNS DIVERSITY
        # ====================================================

        if unique_domain_count >= (
            self.unique_domain_threshold
        ):

            if source_ip not in self.diversity_alerted:

                self.diversity_alerted.add(
                    source_ip
                )


                alerts.append({

                    "timestamp": datetime.now().isoformat(
                        timespec="milliseconds"
                    ),

                    "type": "DNS_DIVERSITY",

                    "severity": "LOW",

                    "source_ip": source_ip,

                    "destination_ip": dns_server,

                    "description": (
                        f"High DNS domain diversity from "
                        f"{source_ip}: "
                        f"{unique_domain_count} unique "
                        f"domains within "
                        f"{self.window} seconds."
                    ),

                    "query_count": query_count,

                    "unique_domains": unique_domain_count,

                    "window": self.window
                })


        # ====================================================
        # RESET BURST ALERT STATE
        # ====================================================

        if query_count < self.threshold:

            self.burst_alerted.discard(
                source_ip
            )


        # ====================================================
        # RESET DIVERSITY ALERT STATE
        # ====================================================

        if unique_domain_count < (
            self.unique_domain_threshold
        ):

            self.diversity_alerted.discard(
                source_ip
            )


        # ====================================================
        # RETURN ALL ALERTS
        # ====================================================

        return alerts
