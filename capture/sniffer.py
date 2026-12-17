import threading
from scapy.all import sniff

from parser.packet_parser import parse_packet
from detection.engine import DetectionEngine
from detection.incident_engine import IncidentEngine

from storage.database import (
    initialize_database,
    queue_packet,
    flush_packets,
    save_dns_query,
    save_alert,
    save_incident,
    resolve_incident as resolve_incident_in_db
)


# ============================================================
# DATABASE INITIALIZATION
# ============================================================

initialize_database()


# ============================================================
# DETECTION ENGINE
# ============================================================

detection_engine = DetectionEngine()


# ============================================================
# INCIDENT ENGINE
# ============================================================

incident_engine = IncidentEngine(
    detection_engine.correlation_engine
)

_incident_lock = threading.Lock()


# ============================================================
# NORMAL TRAFFIC DISPLAY
# ============================================================

def display_event(event):

    protocol = event.get(
        "protocol"
    )


    source_ip = event.get(
        "source_ip",
        "N/A"
    )


    destination_ip = event.get(
        "destination_ip",
        "N/A"
    )


    source_port = event.get(
        "source_port"
    )


    destination_port = event.get(
        "destination_port"
    )


    # ========================================================
    # ARP
    # ========================================================

    if protocol == "ARP":

        print(
            f"[ARP] "
            f"{source_ip} -> {destination_ip} "
            f"MAC={event.get('source_mac', 'N/A')}",
            flush=True
        )

        return


    # ========================================================
    # DNS
    # ========================================================

    if protocol == "DNS":

        dns = event.get(
            "dns"
        )


        if dns:

            print(
                f"[DNS] "
                f"{dns.get('source_ip', 'N/A')} -> "
                f"{dns.get('dns_server', 'N/A')} "
                f"{dns.get('domain', 'N/A')}",
                flush=True
            )

        return


    # ========================================================
    # TCP
    # ========================================================

    if protocol == "TCP":

        print(
            f"[TCP] "
            f"{source_ip}:{source_port} -> "
            f"{destination_ip}:{destination_port}",
            flush=True
        )

        return


    # ========================================================
    # UDP
    # ========================================================

    if protocol == "UDP":

        print(
            f"[UDP] "
            f"{source_ip}:{source_port} -> "
            f"{destination_ip}:{destination_port}",
            flush=True
        )

        return


    # ========================================================
    # ICMP
    # ========================================================

    if protocol == "ICMP":

        print(
            f"[ICMP] "
            f"{source_ip} -> "
            f"{destination_ip}",
            flush=True
        )

        return


# ============================================================
# INCIDENT RESOLUTION DISPLAY
# ============================================================

def display_resolved_incident(incident):

    print()

    print(
        "=" * 70
    )

    print(
        "✅ SECURITY INCIDENT RESOLVED"
    )

    print(
        "=" * 70
    )


    print(
        f"Source       : "
        f"{incident.get('source_ip', 'N/A')}"
    )


    print(
        f"Target       : "
        f"{incident.get('destination_ip', 'N/A')}"
    )


    print(
        f"Severity     : "
        f"{incident.get('severity', 'N/A')}"
    )


    print(
        f"Final Score  : "
        f"{incident.get('incident_score', 0)}/100"
    )


    print(
        f"Alert Count  : "
        f"{incident.get('alert_count', 0)}"
    )


    print(
        f"Detections   : "
        f"{incident.get('detection_types', [])}"
    )


    print(
        f"Status       : "
        f"{incident.get('status', 'RESOLVED')}"
    )


    print(
        "=" * 70
    )

    print()


# ============================================================
# CHECK AUTOMATIC INCIDENT RESOLUTION
# ============================================================

def check_incident_resolution():

    try:

        with _incident_lock:
            resolved_incidents = (
                incident_engine.check_expired_incidents()
            )


        for resolved in resolved_incidents:

            source_ip = resolved.get(
                "source_ip"
            )


            # ------------------------------------------------
            # RESOLVE INCIDENT IN SQLITE
            # ------------------------------------------------

            try:

                database_incident = (
                    resolve_incident_in_db(
                        source_ip
                    )
                )


                # ---------------------------------------------
                # Prefer the database result because it
                # represents the persisted RESOLVED state.
                # ---------------------------------------------

                if database_incident:

                    resolved = database_incident


            except Exception as error:

                print(
                    f"[DATABASE ERROR] "
                    f"Could not resolve incident: {error}",
                    flush=True
                )


            # ------------------------------------------------
            # DISPLAY RESOLUTION
            # ------------------------------------------------

            display_resolved_incident(
                resolved
            )


    except Exception as error:

        print(
            f"[INCIDENT ERROR] "
            f"Could not check incident resolution: {error}",
            flush=True
        )


# ============================================================
# PACKET CALLBACK
# ============================================================

def process_packet(packet):

    try:

        # ====================================================
        # BUILD NORMALIZED EVENT
        # ====================================================

        event = parse_packet(
            packet
        )


        # ====================================================
        # DISPLAY NORMAL TRAFFIC
        # ====================================================

        display_event(
            event
        )


        # ====================================================
        # SAVE PACKET (BATCHED)
        # ====================================================

        try:

            queue_packet(
                event
            )

        except Exception as error:

            print(
                f"[DATABASE ERROR] "
                f"Could not save packet: {error}",
                flush=True
            )


        # ====================================================
        # SAVE DNS QUERY
        # ====================================================

        if event.get("dns"):

            try:

                save_dns_query(
                    event["dns"]
                )

            except Exception as error:

                print(
                    f"[DATABASE ERROR] "
                    f"Could not save DNS query: {error}",
                    flush=True
                )


        # ====================================================
        # DETECTION ENGINE
        # ====================================================

        alerts = detection_engine.process(
            event
        )


        # ====================================================
        # PROCESS GENERATED ALERTS
        # ====================================================

        for alert in alerts:

            # ------------------------------------------------
            # SAVE SECURITY ALERT
            # ------------------------------------------------

            try:

                save_alert(
                    alert
                )

            except Exception as error:

                print(
                    f"[DATABASE ERROR] "
                    f"Could not save alert: {error}",
                    flush=True
                )


            # =================================================
            # SECURITY ALERT DISPLAY
            # =================================================

            print()

            print(
                "!" * 70
            )

            print(
                "🚨 SECURITY ALERT"
            )

            print(
                "!" * 70
            )


            print(
                f"Detection : "
                f"{alert.get('type', 'UNKNOWN')}"
            )


            print(
                f"Severity  : "
                f"{alert.get('severity', 'UNKNOWN')}"
            )


            print(
                f"Source    : "
                f"{alert.get('source_ip', 'N/A')}"
            )


            print(
                f"Target    : "
                f"{alert.get('destination_ip', 'N/A')}"
            )


            # ------------------------------------------------
            # DNS DOMAIN
            # ------------------------------------------------

            if alert.get("domain"):

                print(
                    f"Domain    : "
                    f"{alert.get('domain')}"
                )


            # ------------------------------------------------
            # ANOMALY SCORE
            # ------------------------------------------------

            if alert.get("score") is not None:

                print(
                    f"Score     : "
                    f"{alert.get('score')}/100"
                )


            # ------------------------------------------------
            # QUERY COUNT
            # ------------------------------------------------

            if alert.get("query_count") is not None:

                print(
                    f"Queries   : "
                    f"{alert.get('query_count')}"
                )


            # ------------------------------------------------
            # UNIQUE DOMAINS
            # ------------------------------------------------

            if alert.get("unique_domains") is not None:

                print(
                    f"Unique Domains: "
                    f"{alert.get('unique_domains')}"
                )


            # ------------------------------------------------
            # WINDOW
            # ------------------------------------------------

            if alert.get("window") is not None:

                print(
                    f"Window    : "
                    f"{alert.get('window')} seconds"
                )


            print(
                "!" * 70
            )


            # =================================================
            # INCIDENT ENGINE
            # =================================================

            with _incident_lock:
                incident = (
                    incident_engine.process_alert(
                        alert
                    )
                )


            # =================================================
            # INCIDENT GENERATED
            # =================================================

            if incident:

                # ---------------------------------------------
                # SAVE / UPDATE INCIDENT
                # ---------------------------------------------

                try:

                    save_incident(
                        incident
                    )

                except Exception as error:

                    print(
                        f"[DATABASE ERROR] "
                        f"Could not save incident: {error}",
                        flush=True
                    )


                # ---------------------------------------------
                # INCIDENT ACTION
                # ---------------------------------------------

                action = incident.get(
                    "action",
                    "CREATED"
                )


                # =================================================
                # NEW INCIDENT
                # =================================================

                if action == "CREATED":

                    print()

                    print(
                        "#" * 70
                    )

                    print(
                        "🚨 NEW SECURITY INCIDENT"
                    )

                    print(
                        "#" * 70
                    )


                # =================================================
                # UPDATED INCIDENT
                # =================================================

                else:

                    print()

                    print(
                        "-" * 70
                    )

                    print(
                        "🔄 INCIDENT UPDATED"
                    )

                    print(
                        "-" * 70
                    )


                # =================================================
                # INCIDENT DETAILS
                # =================================================

                print(
                    f"Source       : "
                    f"{incident.get('source_ip', 'N/A')}"
                )


                print(
                    f"Target       : "
                    f"{incident.get('destination_ip', 'N/A')}"
                )


                print(
                    f"Severity     : "
                    f"{incident.get('severity', 'N/A')}"
                )


                print(
                    f"Score        : "
                    f"{incident.get('incident_score', 0)}/100"
                )


                print(
                    f"Alert Count  : "
                    f"{incident.get('alert_count', 0)}"
                )


                print(
                    f"Detections   : "
                    f"{incident.get('detection_types', [])}"
                )


                print(
                    f"Breakdown    : "
                    f"{incident.get('breakdown', {})}"
                )


                print(
                    f"Description  : "
                    f"{incident.get('description', 'N/A')}"
                )


                # =================================================
                # INCIDENT FOOTER
                # =================================================

                if action == "CREATED":

                    print(
                        "#" * 70
                    )

                else:

                    print(
                        "-" * 70
                    )


                print()


        # ====================================================
        # AUTOMATIC INCIDENT RESOLUTION
        #
        # This is intentionally AFTER alert processing.
        #
        # Therefore:
        # - New activity keeps the incident alive.
        # - An incident with no related alerts for the
        #   existing 60-second correlation window is resolved.
        #
        # No blocking loop or sleep is used.
        # ====================================================

        check_incident_resolution()


    except Exception as error:

        print()

        print(
            f"[PACKET ERROR] {error}",
            flush=True
        )


# ============================================================
# START CAPTURE
# ============================================================

def start_capture(
    interface=None
):

    print()

    print(
        "=" * 70
    )

    print(
        "NETWORK MONITOR"
    )

    print(
        "=" * 70
    )


    if interface:

        print(
            f"Interface : {interface}"
        )

    else:

        print(
            "Interface : default"
        )


    print(
        "Status    : CAPTURING"
    )


    print(
        "=" * 70
    )


    print()


    # ========================================================
    # BACKGROUND INCIDENT RESOLUTION TIMER
    # ========================================================

    stop_event = threading.Event()

    def _resolution_loop():
        while not stop_event.wait(5):
            check_incident_resolution()

    resolution_thread = threading.Thread(
        target=_resolution_loop,
        daemon=True,
    )
    resolution_thread.start()


    # ========================================================
    # LIVE PACKET CAPTURE
    # ========================================================

    try:

        sniff(

            iface=interface,

            prn=process_packet,

            store=False

        )

    finally:

        stop_event.set()
        flush_packets()


# ============================================================
# MODULE ENTRY
# ============================================================

if __name__ == "__main__":

    start_capture(
        "eth0"
    )
