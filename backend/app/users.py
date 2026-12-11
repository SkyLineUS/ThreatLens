"""Local account provisioning. Run after the API has initialized the database."""

import argparse
from getpass import getpass

from . import security
from .main import connect


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    provision = commands.add_parser("set-password")
    provision.add_argument("username")
    provision.add_argument("--role", required=True, choices=["viewer", "analyst", "admin"])
    disable = commands.add_parser("disable")
    disable.add_argument("username")
    args = parser.parse_args()
    try:
        if args.command == "disable":
            with connect() as connection:
                security.disable(connection, args.username)
            print("Account disabled and sessions revoked.")
            return
        password = getpass("New password: ")
        if password != getpass("Repeat password: "):
            raise ValueError("Passwords do not match.")
        with connect() as connection:
            security.provision(connection, args.username, args.role, password)
    except ValueError as exc:
        parser.exit(1, f"{exc}\n")
    print("Account saved and previous sessions revoked.")


if __name__ == "__main__":
    main()
