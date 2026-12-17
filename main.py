import argparse

from capture.sniffer import start_capture
from dashboard.server import start_dashboard
from storage.database import initialize_database


# ==========================================
# CONFIGURATION
# ==========================================

INTERFACE = "eth0"
DASHBOARD_PORT = 8080


def parse_args():
    parser = argparse.ArgumentParser(
        description="Real-Time Network Security Monitoring and Incident Detection System"
    )
    parser.add_argument(
        "-i",
        "--iface",
        default=INTERFACE,
        help=f"Network interface to capture on (default: {INTERFACE})",
    )
    parser.add_argument(
        "-p",
        "--port",
        type=int,
        default=DASHBOARD_PORT,
        help=f"Web dashboard port (default: {DASHBOARD_PORT})",
    )
    parser.add_argument(
        "--no-dashboard",
        action="store_true",
        help="Disable the built-in web dashboard",
    )
    return parser.parse_args()


# ==========================================
# START APPLICATION
# ==========================================

def main():
    args = parse_args()

    print("=" * 70)
    print("              NETWORK MONITOR v0.6")
    print("=" * 70)
    print()

    print("[*] Initializing database...")
    initialize_database()
    print("[+] Database ready.")
    print()

    print(f"[*] Interface: {args.iface}")
    print()

    if not args.no_dashboard:
        try:
            start_dashboard(
                port=args.port,
                background=True,
            )
            print(f"[+] Web dashboard: http://127.0.0.1:{args.port}")
        except OSError as error:
            print(f"[!] Dashboard not started on port {args.port}: {error}")
        print()

    try:
        start_capture(args.iface)
    except KeyboardInterrupt:
        print("\n[*] Capture stopped.")
        print("[*] Network data saved to database.")


# ==========================================
# PROGRAM ENTRY
# ==========================================

if __name__ == "__main__":
    main()
