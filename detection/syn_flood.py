import time
from collections import defaultdict, deque
from datetime import datetime


SYN_FLOOD_WINDOW = 5
SYN_FLOOD_THRESHOLD = 50


def _extract_tcp_flags(event):
    flags = event.get("tcp_flags")
    if flags:
        return str(flags)

    details = event.get("details") or ""
    if "Flags=" in details:
        return details.split("Flags=", 1)[1].split()[0]

    return ""


class SYNFloodDetector:
    """Detect high-rate TCP SYN packet floods from a source to a target."""

    def __init__(
        self,
        window=SYN_FLOOD_WINDOW,
        threshold=SYN_FLOOD_THRESHOLD,
    ):
        self.window = window
        self.threshold = threshold
        self.activity = defaultdict(deque)
        self.alerted = set()

    def process(self, event):
        if event.get("protocol") not in ("TCP", "TCPv6"):
            return None

        flags = _extract_tcp_flags(event)
        if "S" not in flags or "A" in flags:
            return None

        source_ip = event.get("source_ip")
        destination_ip = event.get("destination_ip")

        if not source_ip or not destination_ip:
            return None

        current_time = time.time()
        key = (source_ip, destination_ip)
        activity = self.activity[key]
        activity.append(current_time)

        cutoff = current_time - self.window
        while activity and activity[0] < cutoff:
            activity.popleft()

        syn_count = len(activity)

        if syn_count >= self.threshold:
            if key in self.alerted:
                return None

            self.alerted.add(key)

            return {
                "timestamp": datetime.now().isoformat(timespec="milliseconds"),
                "type": "SYN_FLOOD",
                "severity": "HIGH",
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "packet_count": syn_count,
                "window": self.window,
                "description": (
                    f"Possible TCP SYN flood from {source_ip} against "
                    f"{destination_ip}: {syn_count} SYN packets "
                    f"observed within {self.window} seconds."
                ),
            }

        self.alerted.discard(key)
        return None
