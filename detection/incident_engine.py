from datetime import datetime

from detection.incident_scorer import (
    IncidentScorer
)

from detection.correlation_engine import (
    CORRELATION_WINDOW
)

from storage.database import (
    get_active_incidents,
    resolve_incident as resolve_incident_in_db
)


# ============================================================
# INCIDENT ENGINE
# ============================================================

class IncidentEngine:

    def __init__(
        self,
        correlation_engine
    ):
        """
        Connect the correlation engine with the incident
        scoring engine.

        Only one active incident is maintained per source IP.

        Previously unresolved incidents are checked during
        startup recovery.
        """

        self.correlation_engine = (
            correlation_engine
        )

        self.scorer = (
            IncidentScorer()
        )

        # ----------------------------------------------------
        # Active incidents
        #
        # {
        #     "192.168.44.128": incident
        # }
        # ----------------------------------------------------

        self.active_incidents = {}


        # ----------------------------------------------------
        # Restore valid active incidents
        # ----------------------------------------------------

        self.load_active_incidents()


    # ========================================================
    # LOAD ACTIVE INCIDENTS
    # ========================================================

    def load_active_incidents(self):
        """
        Restore unresolved incidents from SQLite.

        Incidents older than the existing correlation window
        are considered expired and are resolved immediately.

        Recent unresolved incidents are restored into memory.
        """

        try:

            incidents = get_active_incidents()


            current_time = datetime.now()


            for incident in incidents:

                source_ip = incident.get(
                    "source_ip"
                )


                if not source_ip:

                    continue


                # ------------------------------------------------
                # Parse persisted timestamp
                # ------------------------------------------------

                timestamp_text = incident.get(
                    "timestamp"
                )


                incident_time = None


                if timestamp_text:

                    try:

                        incident_time = (
                            datetime.fromisoformat(
                                timestamp_text
                            )
                        )

                    except ValueError:

                        incident_time = None


                # ------------------------------------------------
                # Determine whether the incident has expired
                # ------------------------------------------------

                if incident_time:

                    age_seconds = (
                        current_time - incident_time
                    ).total_seconds()


                    if age_seconds > CORRELATION_WINDOW:

                        print(
                            f"[INCIDENT RECOVERY] "
                            f"Expired incident found: "
                            f"{source_ip} "
                            f"({int(age_seconds)}s old)",
                            flush=True
                        )


                        # -----------------------------------------
                        # Resolve stale incident in SQLite
                        # -----------------------------------------

                        try:

                            resolved = (
                                resolve_incident_in_db(
                                    source_ip
                                )
                            )


                            if resolved:

                                print(
                                    f"[INCIDENT RECOVERY] "
                                    f"Resolved stale incident: "
                                    f"{source_ip}",
                                    flush=True
                                )


                        except Exception as error:

                            print(
                                f"[DATABASE ERROR] "
                                f"Could not resolve stale "
                                f"incident {source_ip}: "
                                f"{error}",
                                flush=True
                            )


                        # -----------------------------------------
                        # Do not restore expired incident
                        # -----------------------------------------

                        continue


                # ------------------------------------------------
                # Convert detection types from database format
                # ------------------------------------------------

                detection_types = (
                    incident.get(
                        "detection_types",
                        []
                    )
                )


                if isinstance(
                    detection_types,
                    str
                ):

                    detection_types = [
                        item.strip()
                        for item in detection_types.split(",")
                        if item.strip()
                    ]


                incident["detection_types"] = (
                    detection_types
                )


                # ------------------------------------------------
                # Database does not currently persist breakdown.
                # ------------------------------------------------

                incident.setdefault(
                    "breakdown",
                    {}
                )


                # ------------------------------------------------
                # Restore lifecycle state.
                # ------------------------------------------------

                incident["status"] = (
                    "ACTIVE"
                )


                incident["action"] = (
                    "RESTORED"
                )


                self.active_incidents[
                    source_ip
                ] = incident


                print(
                    f"[INCIDENT RECOVERY] "
                    f"Restored active incident: "
                    f"{source_ip}",
                    flush=True
                )


        except Exception as error:

            print(
                f"[INCIDENT ERROR] "
                f"Could not restore active incidents: "
                f"{error}",
                flush=True
            )


    # ========================================================
    # PROCESS ALERT
    # ========================================================

    def process_alert(
        self,
        alert
    ):
        """
        Add an alert to correlation history.

        If multiple detection types are observed from the same
        source, create or update one active incident.
        """

        source_ip = alert.get(
            "source_ip"
        )


        if not source_ip:

            return None


        # ----------------------------------------------------
        # Add alert to correlation engine
        # ----------------------------------------------------

        related_alerts = (
            self.correlation_engine
            .add_alert(
                alert
            )
        )


        # ----------------------------------------------------
        # Determine detection types
        # ----------------------------------------------------

        detection_types = {

            item.get("type")

            for item in related_alerts

            if item.get("type")
        }


        # ----------------------------------------------------
        # Need at least two different detection types
        # ----------------------------------------------------

        if len(detection_types) < 2:

            return None


        # ----------------------------------------------------
        # Calculate current incident score
        # ----------------------------------------------------

        result = (
            self.scorer.calculate_score(
                related_alerts
            )
        )


        # ----------------------------------------------------
        # Generate description
        # ----------------------------------------------------

        description = (
            self.scorer.describe(
                result
            )
        )


        # ====================================================
        # EXISTING ACTIVE INCIDENT
        # ====================================================

        if source_ip in self.active_incidents:

            incident = self.active_incidents[
                source_ip
            ]


            # ------------------------------------------------
            # Update incident
            # ------------------------------------------------

            incident["timestamp"] = (
                alert.get(
                    "timestamp"
                )
            )


            incident["destination_ip"] = (
                alert.get(
                    "destination_ip"
                )
            )


            incident["severity"] = (
                result[
                    "risk_level"
                ]
            )


            incident["incident_score"] = (
                result[
                    "score"
                ]
            )


            incident["alert_count"] = (
                result[
                    "alert_count"
                ]
            )


            incident["detection_types"] = (
                result[
                    "detection_types"
                ]
            )


            incident["breakdown"] = (
                result[
                    "breakdown"
                ]
            )


            incident["description"] = (
                description
            )


            # ------------------------------------------------
            # Lifecycle
            # ------------------------------------------------

            incident["status"] = (
                "ACTIVE"
            )


            incident["action"] = (
                "UPDATED"
            )


            return incident


        # ====================================================
        # NEW INCIDENT
        # ====================================================

        incident = {

            "timestamp":
                alert.get(
                    "timestamp"
                ),

            "type":
                "SECURITY_INCIDENT",

            "severity":
                result[
                    "risk_level"
                ],

            "source_ip":
                source_ip,

            "destination_ip":
                alert.get(
                    "destination_ip"
                ),

            "incident_score":
                result[
                    "score"
                ],

            "alert_count":
                result[
                    "alert_count"
                ],

            "detection_types":
                result[
                    "detection_types"
                ],

            "breakdown":
                result[
                    "breakdown"
                ],

            "description":
                description,

            "status":
                "NEW",

            "action":
                "CREATED"
        }


        # ----------------------------------------------------
        # Store active incident
        # ----------------------------------------------------

        self.active_incidents[
            source_ip
        ] = incident


        return incident


    # ========================================================
    # RESOLVE INCIDENT
    # ========================================================

    def resolve_incident(
        self,
        source_ip
    ):
        """
        Resolve the active incident for a source IP.

        The incident is marked RESOLVED and removed from the
        active incident registry.
        """

        if source_ip not in self.active_incidents:

            return None


        incident = self.active_incidents[
            source_ip
        ]


        # ----------------------------------------------------
        # Change lifecycle state
        # ----------------------------------------------------

        incident["status"] = (
            "RESOLVED"
        )


        incident["action"] = (
            "RESOLVED"
        )


        # ----------------------------------------------------
        # Remove from active registry
        # ----------------------------------------------------

        del self.active_incidents[
            source_ip
        ]


        return incident


    # ========================================================
    # CHECK EXPIRED INCIDENTS
    # ========================================================

    def check_expired_incidents(self):
        """
        Check all active incidents against the correlation
        engine's existing activity window.

        If the correlation engine no longer has related alerts
        for a source IP, resolve that incident.
        """

        resolved_incidents = []


        active_sources = list(
            self.active_incidents.keys()
        )


        for source_ip in active_sources:

            related_alerts = (
                self.correlation_engine
                .get_related_alerts(
                    source_ip
                )
            )


            if not related_alerts:

                resolved = (
                    self.resolve_incident(
                        source_ip
                    )
                )


                if resolved:

                    resolved_incidents.append(
                        resolved
                    )


        return resolved_incidents


    # ========================================================
    # GET ACTIVE INCIDENT
    # ========================================================

    def get_active_incident(
        self,
        source_ip
    ):
        """
        Return the active incident for a source IP.
        """

        return self.active_incidents.get(
            source_ip
        )


    # ========================================================
    # GET ALL ACTIVE INCIDENTS
    # ========================================================

    def get_active_incidents(self):
        """
        Return all currently active incidents.
        """

        return list(
            self.active_incidents.values()
        )
