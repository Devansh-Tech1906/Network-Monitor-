import atexit
import sqlite3
import threading
import time
from pathlib import Path


# ============================================================
# DATABASE CONFIGURATION
# ============================================================

DATABASE_PATH = (
    Path(__file__).parent.parent
    / "data"
    / "network.db"
)


# ============================================================
# DATABASE CONNECTION
# ============================================================

def get_connection():
    """
    Create and return a connection to the SQLite database.
    """

    return sqlite3.connect(
        DATABASE_PATH,
        timeout=10.0,
    )


# ============================================================
# INITIALIZE DATABASE
# ============================================================

def initialize_database():
    """
    Create all required database tables.

    Existing data is preserved.
    Safe migrations are performed for existing databases.
    """

    # --------------------------------------------------------
    # Make sure data directory exists
    # --------------------------------------------------------

    DATABASE_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    connection = get_connection()
    cursor = connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL;")
    cursor.execute("PRAGMA synchronous=NORMAL;")


    # ========================================================
    # PACKETS TABLE
    # ========================================================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS packets (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            timestamp TEXT NOT NULL,

            source_mac TEXT,

            destination_mac TEXT,

            source_ip TEXT,

            destination_ip TEXT,

            protocol TEXT,

            source_port INTEGER,

            destination_port INTEGER,

            packet_size INTEGER,

            details TEXT
        )
    """)


    # ========================================================
    # DNS QUERIES TABLE
    # ========================================================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS dns_queries (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            timestamp TEXT NOT NULL,

            source_ip TEXT,

            dns_server TEXT,

            domain TEXT,

            query_type TEXT
        )
    """)


    # ========================================================
    # SECURITY ALERTS TABLE
    # ========================================================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            timestamp TEXT NOT NULL,

            alert_type TEXT NOT NULL,

            severity TEXT NOT NULL,

            source_ip TEXT,

            destination_ip TEXT,

            description TEXT,

            status TEXT DEFAULT 'NEW',

            old_mac TEXT,

            new_mac TEXT,

            domain TEXT,

            anomaly_score INTEGER,

            domain_length INTEGER,

            numeric_ratio REAL,

            label_count INTEGER,

            entropy REAL,

            query_count INTEGER,

            unique_domains INTEGER,

            window_seconds INTEGER
        )
    """)


    # ========================================================
    # ALERT TABLE MIGRATION
    # ========================================================

    cursor.execute("""
        PRAGMA table_info(alerts)
    """)

    existing_alert_columns = {
        row[1]
        for row in cursor.fetchall()
    }


    alert_columns = {

        "domain":
            "TEXT",

        "anomaly_score":
            "INTEGER",

        "domain_length":
            "INTEGER",

        "numeric_ratio":
            "REAL",

        "label_count":
            "INTEGER",

        "entropy":
            "REAL",

        "query_count":
            "INTEGER",

        "unique_domains":
            "INTEGER",

        "window_seconds":
            "INTEGER"
    }


    for column_name, column_type in (
        alert_columns.items()
    ):

        if column_name not in existing_alert_columns:

            cursor.execute(
                f"""
                ALTER TABLE alerts
                ADD COLUMN {column_name}
                {column_type}
                """
            )


    # ========================================================
    # SECURITY INCIDENTS TABLE
    # ========================================================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            timestamp TEXT NOT NULL,

            incident_type TEXT NOT NULL,

            severity TEXT NOT NULL,

            source_ip TEXT,

            destination_ip TEXT,

            incident_score INTEGER,

            alert_count INTEGER,

            detection_types TEXT,

            description TEXT,

            status TEXT DEFAULT 'NEW'
        )
    """)


    # ========================================================
    # ARP BASELINE TABLE
    # ========================================================

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS arp_baseline (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            ip_address TEXT NOT NULL UNIQUE,

            mac_address TEXT NOT NULL,

            first_seen TEXT NOT NULL,

            last_seen TEXT NOT NULL
        )
    """)


    # ========================================================
    # COMMIT
    # ========================================================

    connection.commit()

    connection.close()




# ============================================================
# SAVE PACKET
# ============================================================

def save_packet(packet_data):
    """
    Save a parsed packet into the packets table.
    """

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO packets (

            timestamp,

            source_mac,

            destination_mac,

            source_ip,

            destination_ip,

            protocol,

            source_port,

            destination_port,

            packet_size,

            details

        )

        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

    """, (

        packet_data["timestamp"],

        packet_data["source_mac"],

        packet_data["destination_mac"],

        packet_data["source_ip"],

        packet_data["destination_ip"],

        packet_data["protocol"],

        packet_data["source_port"],

        packet_data["destination_port"],

        packet_data["packet_size"],

        packet_data["details"]

    ))

    connection.commit()

    connection.close()


_PACKET_BATCH_SIZE = 50
_PACKET_FLUSH_INTERVAL = 1.0
_packet_buffer = []
_packet_lock = threading.Lock()
_last_flush_time = time.monotonic()


def flush_packets():
    """Flush buffered packets to SQLite in a single transaction."""
    global _last_flush_time

    with _packet_lock:
        if not _packet_buffer:
            _last_flush_time = time.monotonic()
            return 0
        batch = _packet_buffer[:]
        _packet_buffer.clear()
        _last_flush_time = time.monotonic()

    connection = get_connection()
    cursor = connection.cursor()
    cursor.executemany(
        """
        INSERT INTO packets (
            timestamp, source_mac, destination_mac,
            source_ip, destination_ip, protocol,
            source_port, destination_port, packet_size, details
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        batch,
    )
    connection.commit()
    connection.close()
    return len(batch)


def queue_packet(packet_data):
    """Buffer a parsed packet and flush to SQLite in batches."""
    row = (
        packet_data["timestamp"],
        packet_data["source_mac"],
        packet_data["destination_mac"],
        packet_data["source_ip"],
        packet_data["destination_ip"],
        packet_data["protocol"],
        packet_data["source_port"],
        packet_data["destination_port"],
        packet_data["packet_size"],
        packet_data["details"],
    )

    should_flush = False
    with _packet_lock:
        _packet_buffer.append(row)
        if (
            len(_packet_buffer) >= _PACKET_BATCH_SIZE
            or (time.monotonic() - _last_flush_time) >= _PACKET_FLUSH_INTERVAL
        ):
            should_flush = True

    if should_flush:
        flush_packets()


atexit.register(flush_packets)


# ============================================================
# SAVE DNS QUERY
# ============================================================

def save_dns_query(dns_data):
    """
    Save a DNS query into the dns_queries table.
    """

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO dns_queries (

            timestamp,

            source_ip,

            dns_server,

            domain,

            query_type

        )

        VALUES (?, ?, ?, ?, ?)

    """, (

        dns_data["timestamp"],

        dns_data["source_ip"],

        dns_data["dns_server"],

        dns_data["domain"],

        dns_data["query_type"]

    ))

    connection.commit()

    connection.close()




# ============================================================
# SAVE SECURITY ALERT
# ============================================================

def save_alert(alert):
    """
    Save a security alert into the alerts table.

    Supports:

        PORT_SCAN
        ARP_ANOMALY
        DNS_QUERY_BURST
        DNS_DIVERSITY
        DNS_DOMAIN_ANOMALY
    """

    connection = get_connection()
    cursor = connection.cursor()


    # ========================================================
    # DOMAIN FEATURES
    # ========================================================

    domain_features = alert.get(
        "domain_features",
        {}
    )


    # ========================================================
    # INSERT ALERT
    # ========================================================

    cursor.execute("""
        INSERT INTO alerts (

            timestamp,

            alert_type,

            severity,

            source_ip,

            destination_ip,

            description,

            status,

            old_mac,

            new_mac,

            domain,

            anomaly_score,

            domain_length,

            numeric_ratio,

            label_count,

            entropy,

            query_count,

            unique_domains,

            window_seconds

        )

        VALUES (
            ?, ?, ?, ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?, ?, ?, ?
        )

    """, (

        alert["timestamp"],

        alert["type"],

        alert["severity"],

        alert.get(
            "source_ip"
        ),

        alert.get(
            "destination_ip"
        ),

        alert.get(
            "description"
        ),

        alert.get(
            "status",
            "NEW"
        ),

        alert.get(
            "old_mac"
        ),

        alert.get(
            "new_mac"
        ),

        alert.get(
            "domain"
        ),

        alert.get(
            "score"
        ),

        domain_features.get(
            "length"
        ),

        domain_features.get(
            "numeric_ratio"
        ),

        domain_features.get(
            "label_count"
        ),

        domain_features.get(
            "entropy"
        ),

        alert.get(
            "query_count"
        ),

        alert.get(
            "unique_domains"
        ),

        alert.get(
            "window"
        )

    ))


    connection.commit()

    connection.close()




# ============================================================
# SAVE / UPDATE SECURITY INCIDENT
# ============================================================

def save_incident(incident):
    """
    Save or update a correlated security incident.

    If an active incident already exists for the same source IP,
    update that incident instead of creating another row.

    Resolved incidents are not updated.
    """

    connection = get_connection()
    cursor = connection.cursor()


    # ========================================================
    # INCIDENT DATA
    # ========================================================

    source_ip = incident.get(
        "source_ip"
    )


    detection_types = incident.get(
        "detection_types",
        []
    )


    detection_types_text = ", ".join(
        detection_types
    )


    # ========================================================
    # FIND EXISTING ACTIVE INCIDENT
    # ========================================================

    cursor.execute("""
        SELECT
            id

        FROM incidents

        WHERE source_ip = ?

        AND status != 'RESOLVED'

        ORDER BY id DESC

        LIMIT 1
    """, (
        source_ip,
    ))


    existing = cursor.fetchone()


    # ========================================================
    # UPDATE EXISTING INCIDENT
    # ========================================================

    if existing:

        incident_id = existing[0]


        cursor.execute("""
            UPDATE incidents

            SET

                timestamp = ?,

                incident_type = ?,

                severity = ?,

                destination_ip = ?,

                incident_score = ?,

                alert_count = ?,

                detection_types = ?,

                description = ?,

                status = ?

            WHERE id = ?

        """, (

            incident.get(
                "timestamp"
            ),

            incident.get(
                "type",
                "SECURITY_INCIDENT"
            ),

            incident.get(
                "severity",
                "LOW"
            ),

            incident.get(
                "destination_ip"
            ),

            incident.get(
                "incident_score",
                0
            ),

            incident.get(
                "alert_count",
                0
            ),

            detection_types_text,

            incident.get(
                "description"
            ),

            incident.get(
                "status",
                "NEW"
            ),

            incident_id

        ))


    # ========================================================
    # CREATE NEW INCIDENT
    # ========================================================

    else:

        cursor.execute("""
            INSERT INTO incidents (

                timestamp,

                incident_type,

                severity,

                source_ip,

                destination_ip,

                incident_score,

                alert_count,

                detection_types,

                description,

                status

            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

        """, (

            incident.get(
                "timestamp"
            ),

            incident.get(
                "type",
                "SECURITY_INCIDENT"
            ),

            incident.get(
                "severity",
                "LOW"
            ),

            source_ip,

            incident.get(
                "destination_ip"
            ),

            incident.get(
                "incident_score",
                0
            ),

            incident.get(
                "alert_count",
                0
            ),

            detection_types_text,

            incident.get(
                "description"
            ),

            incident.get(
                "status",
                "NEW"
            )

        ))


    # ========================================================
    # COMMIT
    # ========================================================

    connection.commit()

    connection.close()




# ============================================================
# GET ARP BASELINE
# ============================================================

def get_arp_baseline(ip_address):
    """
    Retrieve the stored IP → MAC mapping.

    Returns:
        None if the IP has never been seen.

        Dictionary containing:
            mac_address
            first_seen
            last_seen
    """

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            mac_address,
            first_seen,
            last_seen

        FROM arp_baseline

        WHERE ip_address = ?
    """, (
        ip_address,
    ))

    result = cursor.fetchone()

    connection.close()


    if result is None:

        return None


    return {
        "mac_address": result[0],
        "first_seen": result[1],
        "last_seen": result[2]
    }


# ============================================================
# SAVE / UPDATE ARP BASELINE
# ============================================================

def save_arp_baseline(
    ip_address,
    mac_address,
    timestamp
):
    """
    Create or update an IP → MAC baseline.
    """

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO arp_baseline (

            ip_address,

            mac_address,

            first_seen,

            last_seen

        )

        VALUES (?, ?, ?, ?)

        ON CONFLICT(ip_address)

        DO UPDATE SET

            mac_address = excluded.mac_address,

            last_seen = excluded.last_seen

    """, (

        ip_address,

        mac_address,

        timestamp,

        timestamp

    ))

    connection.commit()

    connection.close()




# ============================================================
# GET ALL ARP BASELINES
# ============================================================

def get_all_arp_baselines():
    """
    Return all known IP → MAC mappings.
    """

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            ip_address,
            mac_address,
            first_seen,
            last_seen

        FROM arp_baseline

        ORDER BY ip_address
    """)

    rows = cursor.fetchall()

    connection.close()


    baselines = []


    for row in rows:

        baselines.append({

            "ip_address":
                row[0],

            "mac_address":
                row[1],

            "first_seen":
                row[2],

            "last_seen":
                row[3]

        })


    return baselines

# ============================================================
# INCIDENT LIFECYCLE
# ============================================================

def update_incident_status(
    incident_id,
    status
):
    """
    Update the lifecycle status of an incident.

    Supported statuses:

        NEW
        INVESTIGATING
        RESOLVED
    """

    allowed_statuses = {
        "NEW",
        "INVESTIGATING",
        "RESOLVED"
    }


    if status not in allowed_statuses:

        raise ValueError(
            f"Invalid incident status: {status}"
        )


    connection = get_connection()
    cursor = connection.cursor()


    cursor.execute("""
        UPDATE incidents

        SET status = ?

        WHERE id = ?

    """, (
        status,
        incident_id
    ))


    connection.commit()

    updated_rows = cursor.rowcount

    connection.close()


    return updated_rows > 0


# ============================================================
# GET INCIDENT BY ID
# ============================================================

def get_incident(
    incident_id
):
    """
    Retrieve one incident by ID.
    """

    connection = get_connection()
    cursor = connection.cursor()


    cursor.execute("""
        SELECT

            id,

            timestamp,

            incident_type,

            severity,

            source_ip,

            destination_ip,

            incident_score,

            alert_count,

            detection_types,

            description,

            status

        FROM incidents

        WHERE id = ?

    """, (
        incident_id,
    ))


    row = cursor.fetchone()

    connection.close()


    if row is None:

        return None


    return {

        "id":
            row[0],

        "timestamp":
            row[1],

        "incident_type":
            row[2],

        "severity":
            row[3],

        "source_ip":
            row[4],

        "destination_ip":
            row[5],

        "incident_score":
            row[6],

        "alert_count":
            row[7],

        "detection_types":
            row[8],

        "description":
            row[9],

        "status":
            row[10]
    }


# ============================================================
# GET ACTIVE INCIDENTS
# ============================================================

def get_active_incidents():
    """
    Return all incidents that are not resolved.
    """

    connection = get_connection()
    cursor = connection.cursor()


    cursor.execute("""
        SELECT

            id,

            timestamp,

            incident_type,

            severity,

            source_ip,

            destination_ip,

            incident_score,

            alert_count,

            detection_types,

            description,

            status

        FROM incidents

        WHERE status != 'RESOLVED'

        ORDER BY timestamp DESC
    """)


    rows = cursor.fetchall()

    connection.close()


    incidents = []


    for row in rows:

        incidents.append({

            "id":
                row[0],

            "timestamp":
                row[1],

            "incident_type":
                row[2],

            "severity":
                row[3],

            "source_ip":
                row[4],

            "destination_ip":
                row[5],

            "incident_score":
                row[6],

            "alert_count":
                row[7],

            "detection_types":
                row[8],

            "description":
                row[9],

            "status":
                row[10]

        })


    return incidents

# ============================================================
# RESOLVE SECURITY INCIDENT
# ============================================================

def resolve_incident(
    source_ip
):
    """
    Resolve the currently active incident for a source IP.

    The incident remains in the database for historical
    purposes, but its status becomes RESOLVED.

    Returns:

        resolved incident dictionary

    or:

        None
    """

    connection = get_connection()
    cursor = connection.cursor()


    # ========================================================
    # FIND ACTIVE INCIDENT
    # ========================================================

    cursor.execute("""
        SELECT
            id,
            timestamp,
            incident_type,
            severity,
            source_ip,
            destination_ip,
            incident_score,
            alert_count,
            detection_types,
            description,
            status

        FROM incidents

        WHERE source_ip = ?

        AND status != 'RESOLVED'

        ORDER BY id DESC

        LIMIT 1
    """, (
        source_ip,
    ))


    row = cursor.fetchone()


    # ========================================================
    # NO ACTIVE INCIDENT
    # ========================================================

    if not row:

        connection.close()

        return None


    incident_id = row[0]


    # ========================================================
    # MARK RESOLVED
    # ========================================================

    cursor.execute("""
        UPDATE incidents

        SET status = 'RESOLVED'

        WHERE id = ?

    """, (
        incident_id,
    ))


    connection.commit()


    # ========================================================
    # BUILD RESULT
    # ========================================================

    resolved_incident = {

        "id":
            row[0],

        "timestamp":
            row[1],

        "type":
            row[2],

        "severity":
            row[3],

        "source_ip":
            row[4],

        "destination_ip":
            row[5],

        "incident_score":
            row[6],

        "alert_count":
            row[7],

        "detection_types":
            (
                row[8].split(", ")
                if row[8]
                else []
            ),

        "description":
            row[9],

        "status":
            "RESOLVED",

        "action":
            "RESOLVED"
    }


    # ========================================================
    # CLOSE CONNECTION
    # ========================================================

    connection.close()


    return resolved_incident


# ============================================================
# DASHBOARD QUERY HELPERS
# ============================================================

def get_dashboard_stats():
    """
    Return aggregate counts and breakdowns for the dashboard.
    """

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("SELECT COUNT(*) FROM packets")
    total_packets = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM dns_queries")
    total_dns_queries = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM alerts")
    total_alerts = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM incidents")
    total_incidents = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM incidents WHERE status != 'RESOLVED'"
    )
    active_incidents = cursor.fetchone()[0]

    cursor.execute(
        """
        SELECT COALESCE(protocol, 'UNKNOWN'), COUNT(*)
        FROM packets
        GROUP BY protocol
        ORDER BY COUNT(*) DESC
        LIMIT 8
        """
    )
    protocol_breakdown = [
        {"protocol": row[0], "count": row[1]}
        for row in cursor.fetchall()
    ]

    cursor.execute(
        """
        SELECT alert_type, COUNT(*)
        FROM alerts
        GROUP BY alert_type
        ORDER BY COUNT(*) DESC
        """
    )
    alert_breakdown = [
        {"type": row[0], "count": row[1]}
        for row in cursor.fetchall()
    ]

    cursor.execute(
        """
        SELECT source_ip, COUNT(*) AS cnt
        FROM packets
        WHERE source_ip IS NOT NULL
        GROUP BY source_ip
        ORDER BY cnt DESC
        LIMIT 6
        """
    )
    top_talkers = [
        {"ip": row[0], "count": row[1]}
        for row in cursor.fetchall()
    ]

    cursor.execute(
        """
        SELECT source_ip, COUNT(*) AS cnt
        FROM alerts
        WHERE source_ip IS NOT NULL
        GROUP BY source_ip
        ORDER BY cnt DESC
        LIMIT 6
        """
    )
    top_alert_sources = [
        {"ip": row[0], "count": row[1]}
        for row in cursor.fetchall()
    ]

    cursor.execute(
        """
        SELECT substr(timestamp, 1, 16) AS bucket, COUNT(*)
        FROM packets
        GROUP BY bucket
        ORDER BY bucket DESC
        LIMIT 20
        """
    )
    packet_timeline = {row[0]: row[1] for row in cursor.fetchall()}

    cursor.execute(
        """
        SELECT substr(timestamp, 1, 16) AS bucket, COUNT(*)
        FROM alerts
        GROUP BY bucket
        ORDER BY bucket DESC
        LIMIT 20
        """
    )
    alert_timeline = {row[0]: row[1] for row in cursor.fetchall()}

    all_buckets = sorted(set(packet_timeline) | set(alert_timeline))[-20:]
    activity_timeline = [
        {
            "bucket": b,
            "packets": packet_timeline.get(b, 0),
            "alerts": alert_timeline.get(b, 0),
        }
        for b in all_buckets
    ]

    connection.close()

    return {
        "total_packets": total_packets,
        "total_dns_queries": total_dns_queries,
        "total_alerts": total_alerts,
        "total_incidents": total_incidents,
        "active_incidents": active_incidents,
        "protocol_breakdown": protocol_breakdown,
        "alert_breakdown": alert_breakdown,
        "top_talkers": top_talkers,
        "top_alert_sources": top_alert_sources,
        "activity_timeline": activity_timeline,
    }


def get_recent_packets(limit=50):
    """
    Return the most recent captured packets.
    """

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT
            id,
            timestamp,
            source_ip,
            destination_ip,
            protocol,
            source_port,
            destination_port,
            packet_size,
            details
        FROM packets
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    )

    rows = cursor.fetchall()
    connection.close()

    return [
        {
            "id": row[0],
            "timestamp": row[1],
            "source_ip": row[2],
            "destination_ip": row[3],
            "protocol": row[4],
            "source_port": row[5],
            "destination_port": row[6],
            "packet_size": row[7],
            "details": row[8],
        }
        for row in rows
    ]


def get_recent_alerts(limit=50):
    """
    Return the most recent security alerts.
    """

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT
            id,
            timestamp,
            alert_type,
            severity,
            source_ip,
            destination_ip,
            domain,
            anomaly_score,
            query_count,
            unique_domains,
            description,
            status
        FROM alerts
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    )

    rows = cursor.fetchall()
    connection.close()

    return [
        {
            "id": row[0],
            "timestamp": row[1],
            "alert_type": row[2],
            "severity": row[3],
            "source_ip": row[4],
            "destination_ip": row[5],
            "domain": row[6],
            "anomaly_score": row[7],
            "query_count": row[8],
            "unique_domains": row[9],
            "description": row[10],
            "status": row[11],
        }
        for row in rows
    ]


def get_recent_incidents(limit=50):
    """
    Return the most recent security incidents.
    """

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT
            id,
            timestamp,
            incident_type,
            severity,
            source_ip,
            destination_ip,
            incident_score,
            alert_count,
            detection_types,
            description,
            status
        FROM incidents
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    )

    rows = cursor.fetchall()
    connection.close()

    return [
        {
            "id": row[0],
            "timestamp": row[1],
            "incident_type": row[2],
            "severity": row[3],
            "source_ip": row[4],
            "destination_ip": row[5],
            "incident_score": row[6],
            "alert_count": row[7],
            "detection_types": row[8],
            "description": row[9],
            "status": row[10],
        }
        for row in rows
    ]


def get_recent_dns_queries(limit=50):
    """
    Return the most recent logged DNS queries.
    """

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT
            id,
            timestamp,
            source_ip,
            dns_server,
            domain,
            query_type
        FROM dns_queries
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    )

    rows = cursor.fetchall()
    connection.close()

    return [
        {
            "id": row[0],
            "timestamp": row[1],
            "source_ip": row[2],
            "dns_server": row[3],
            "domain": row[4],
            "query_type": row[5],
        }
        for row in rows
    ]


def get_alerts_for_source(source_ip, limit=25):
    """Return recent alerts associated with a specific source IP."""
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT
            id,
            timestamp,
            alert_type,
            severity,
            source_ip,
            destination_ip,
            domain,
            anomaly_score,
            description,
            status
        FROM alerts
        WHERE source_ip = ?
        ORDER BY id DESC
        LIMIT ?
        """,
        (source_ip, limit),
    )

    rows = cursor.fetchall()
    connection.close()

    return [
        {
            "id": row[0],
            "timestamp": row[1],
            "alert_type": row[2],
            "severity": row[3],
            "source_ip": row[4],
            "destination_ip": row[5],
            "domain": row[6],
            "anomaly_score": row[7],
            "description": row[8],
            "status": row[9],
        }
        for row in rows
    ]
