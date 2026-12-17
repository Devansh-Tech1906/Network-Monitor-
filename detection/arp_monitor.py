import time
from datetime import datetime

from storage.database import (
    get_arp_baseline,
    save_arp_baseline
)


# ============================================================
# ARP ANOMALY DETECTOR
# ============================================================

class ARPMonitor:

    def __init__(self, alert_cooldown=10):
        """
        ARP baseline is stored in SQLite.

        Keep the trusted baseline intact when a MAC change is
        observed, and rate-limit repeated alerts for the same
        (source_ip, spoofed_mac) pair using alert_cooldown.
        """

        self.alert_cooldown = alert_cooldown
        self._last_alerted = {}


    # ========================================================
    # PROCESS ARP EVENT
    # ========================================================

    def process(self, event):

        # ----------------------------------------------------
        # Only process ARP packets
        # ----------------------------------------------------

        if event.get("protocol") != "ARP":

            return None


        # ----------------------------------------------------
        # Extract information
        # ----------------------------------------------------

        source_ip = event.get(
            "source_ip"
        )

        source_mac = event.get(
            "source_mac"
        )


        # ----------------------------------------------------
        # Validate
        # ----------------------------------------------------

        if not source_ip:

            return None


        if not source_mac:

            return None


        # ----------------------------------------------------
        # Normalize MAC address
        # ----------------------------------------------------

        source_mac = source_mac.lower()


        # ----------------------------------------------------
        # Current timestamp
        # ----------------------------------------------------

        timestamp = datetime.now().isoformat(
            timespec="milliseconds"
        )


        # ====================================================
        # LOAD PERSISTENT BASELINE
        # ====================================================

        baseline = get_arp_baseline(
            source_ip
        )


        # ====================================================
        # FIRST TIME SEEING THIS IP
        # ====================================================

        if baseline is None:

            save_arp_baseline(
                source_ip,
                source_mac,
                timestamp
            )

            return None


        # ----------------------------------------------------
        # Existing MAC
        # ----------------------------------------------------

        known_mac = baseline[
            "mac_address"
        ].lower()


        # ====================================================
        # NORMAL — SAME MAC
        # ====================================================

        if known_mac == source_mac:

            # Update last_seen timestamp.

            save_arp_baseline(
                source_ip,
                source_mac,
                timestamp
            )

            return None


        # ====================================================
        # MAC ADDRESS CHANGED (preserve trusted baseline)
        # ====================================================

        now = time.time()
        alert_key = (source_ip, source_mac)
        last_time = self._last_alerted.get(alert_key, 0.0)

        if now - last_time < self.alert_cooldown:
            return None

        self._last_alerted[alert_key] = now

        alert = {

            "timestamp": timestamp,

            "type": "ARP_ANOMALY",

            "severity": "HIGH",

            "source_ip": source_ip,

            "destination_ip": None,

            "old_mac": known_mac,

            "new_mac": source_mac,

            "description": (
                f"ARP mapping changed for "
                f"{source_ip}: "
                f"{known_mac} → "
                f"{source_mac}"
            )
        }


        return alert
