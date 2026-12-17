from detection.port_scan import PortScanDetector
from detection.arp_monitor import ARPMonitor
from detection.dns_monitor import DNSMonitor
from detection.network_sweep import NetworkSweepDetector
from detection.syn_flood import SYNFloodDetector
from detection.correlation_engine import CorrelationEngine


# ============================================================
# DETECTION ENGINE
# ============================================================

class DetectionEngine:

    def __init__(self):

        # ----------------------------------------------------
        # Individual detectors
        # ----------------------------------------------------

        self.port_scan_detector = (
            PortScanDetector()
        )

        self.arp_monitor = (
            ARPMonitor()
        )

        self.dns_monitor = (
            DNSMonitor()
        )

        self.network_sweep_detector = (
            NetworkSweepDetector()
        )

        self.syn_flood_detector = (
            SYNFloodDetector()
        )


        # ----------------------------------------------------
        # Correlation engine
        #
        # Kept here so IncidentEngine can access it.
        #
        # IMPORTANT:
        # DetectionEngine does NOT add alerts to it.
        #
        # IncidentEngine owns correlation.
        # ----------------------------------------------------

        self.correlation_engine = (
            CorrelationEngine()
        )


    # ========================================================
    # PROCESS EVENT
    # ========================================================

    def process(self, event):

        alerts = []


        # ====================================================
        # PORT SCAN DETECTION
        # ====================================================

        port_scan_alert = (
            self.port_scan_detector.process(
                event
            )
        )

        if port_scan_alert:

            alerts.append(
                port_scan_alert
            )


        # ====================================================
        # ARP ANOMALY DETECTION
        # ====================================================

        arp_alert = (
            self.arp_monitor.process(
                event
            )
        )

        if arp_alert:

            alerts.append(
                arp_alert
            )


        # ====================================================
        # DNS DETECTION
        # ====================================================

        dns_alerts = (
            self.dns_monitor.process(
                event
            )
        )

        if dns_alerts:

            alerts.extend(
                dns_alerts
            )


        # ====================================================
        # NETWORK SWEEP DETECTION
        # ====================================================

        sweep_alert = (
            self.network_sweep_detector.process(
                event
            )
        )

        if sweep_alert:

            alerts.append(
                sweep_alert
            )


        # ====================================================
        # SYN FLOOD DETECTION
        # ====================================================

        syn_alert = (
            self.syn_flood_detector.process(
                event
            )
        )

        if syn_alert:

            alerts.append(
                syn_alert
            )


        # ====================================================
        # RETURN ALERTS
        # ====================================================
        #
        # Correlation is intentionally NOT performed here.
        #
        # IncidentEngine receives these alerts and handles:
        #
        #     Alert
        #       ↓
        #     Correlation
        #       ↓
        #     Incident scoring
        #
        # This prevents duplicate insertion into the
        # correlation history.
        # ====================================================

        return alerts
