import time
from collections import defaultdict, deque
from datetime import datetime


# ============================================================
# CONFIGURATION
# ============================================================

PORT_SCAN_WINDOW = 10

PORT_SCAN_THRESHOLD = 10


# ============================================================
# PORT SCAN DETECTOR
# ============================================================

class PortScanDetector:

    def __init__(
        self,
        window=PORT_SCAN_WINDOW,
        threshold=PORT_SCAN_THRESHOLD
    ):

        self.window = window
        self.threshold = threshold

        # ----------------------------------------------------
        # Tracks activity for:
        #
        # (source_ip, destination_ip)
        #
        # Example:
        #
        # 192.168.44.1 → 192.168.44.138
        #
        # ----------------------------------------------------

        self.activity = defaultdict(deque)

        # ----------------------------------------------------
        # Tracks whether an alert has already been generated
        # for the current scan episode.
        # ----------------------------------------------------

        self.alerted = set()


    # ========================================================
    # PROCESS PACKET
    # ========================================================

    def process(self, event):

        # ----------------------------------------------------
        # TCP and UDP traffic
        # ----------------------------------------------------

        protocol = event.get("protocol")

        if protocol not in ("TCP", "TCPv6", "UDP", "UDPv6"):
            return None


        source_ip = event.get(
            "source_ip"
        )

        destination_ip = event.get(
            "destination_ip"
        )

        destination_port = event.get(
            "destination_port"
        )


        # ----------------------------------------------------
        # Validate
        # ----------------------------------------------------

        if not source_ip:
            return None

        if not destination_ip:
            return None

        if destination_port is None:
            return None


        current_time = time.time()


        key = (
            source_ip,
            destination_ip,
            protocol,
        )


        activity = self.activity[key]


        # ----------------------------------------------------
        # Add event
        # ----------------------------------------------------

        activity.append(
            (
                current_time,
                destination_port
            )
        )


        # ----------------------------------------------------
        # Remove old events
        # ----------------------------------------------------

        cutoff = (
            current_time
            - self.window
        )


        while activity:

            timestamp, port = activity[0]

            if timestamp >= cutoff:
                break

            activity.popleft()


        # ----------------------------------------------------
        # Unique destination ports
        # ----------------------------------------------------

        unique_ports = {
            port
            for timestamp, port in activity
        }


        # ====================================================
        # DETECTION
        # ====================================================

        if len(unique_ports) >= self.threshold:

            # ------------------------------------------------
            # Already alerted for this scan?
            # ------------------------------------------------

            if key in self.alerted:

                return None


            # ------------------------------------------------
            # Mark as alerted
            # ------------------------------------------------

            self.alerted.add(key)


            # ------------------------------------------------
            # Create alert
            # ------------------------------------------------

            return {
                "timestamp": datetime.now().isoformat(
                    timespec="milliseconds"
                ),

                "type": "PORT_SCAN",

                "severity": "HIGH",

                "protocol": protocol,

                "source_ip": source_ip,

                "destination_ip": destination_ip,

                "port_count": len(unique_ports),

                "ports": sorted(
                    unique_ports
                ),

                "window": self.window,

                "description": (
                    f"Possible {protocol} port scan from "
                    f"{source_ip} against "
                    f"{destination_ip}. "
                    f"{len(unique_ports)} unique "
                    f"destination ports observed "
                    f"within {self.window} seconds."
                )
            }


        # ====================================================
        # RESET AFTER ACTIVITY FALLS BELOW THRESHOLD
        # ====================================================

        if len(unique_ports) < self.threshold:

            self.alerted.discard(
                key
            )


        return None
