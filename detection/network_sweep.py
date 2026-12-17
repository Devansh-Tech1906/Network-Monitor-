import time
from collections import defaultdict, deque
from datetime import datetime


NETWORK_SWEEP_WINDOW = 10
NETWORK_SWEEP_THRESHOLD = 10


class NetworkSweepDetector:
    """Detect a single source probing many unique destination IPs."""

    def __init__(
        self,
        window=NETWORK_SWEEP_WINDOW,
        threshold=NETWORK_SWEEP_THRESHOLD,
    ):
        self.window = window
        self.threshold = threshold
        self.activity = defaultdict(deque)
        self.alerted = set()

    def process(self, event):
        source_ip = event.get("source_ip")
        destination_ip = event.get("destination_ip")

        if not source_ip or not destination_ip or source_ip == destination_ip:
            return None

        current_time = time.time()
        activity = self.activity[source_ip]
        activity.append((current_time, destination_ip))

        cutoff = current_time - self.window
        while activity and activity[0][0] < cutoff:
            activity.popleft()

        unique_targets = {dst for _, dst in activity}

        if len(unique_targets) >= self.threshold:
            if source_ip in self.alerted:
                return None

            self.alerted.add(source_ip)

            return {
                "timestamp": datetime.now().isoformat(timespec="milliseconds"),
                "type": "NETWORK_SWEEP",
                "severity": "MEDIUM",
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "target_count": len(unique_targets),
                "targets": sorted(unique_targets),
                "window": self.window,
                "description": (
                    f"Possible network sweep from {source_ip}: "
                    f"{len(unique_targets)} unique destination IPs "
                    f"observed within {self.window} seconds."
                ),
            }

        self.alerted.discard(source_ip)
        return None
