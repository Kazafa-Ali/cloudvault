"""
make_admin.py — Promote an existing CloudVault user to admin.

Usage:
    python make_admin.py <username>

Examples:
    python make_admin.py alice
    python make_admin.py john
"""

import sys
import os

# Make sure we can import app from the same directory
sys.path.insert(0, os.path.dirname(__file__))

from app import app, db, User


def make_admin(username: str) -> None:
    with app.app_context():
        # Auto-create tables in case this is run before the first app start
        db.create_all()

        user = User.query.filter_by(username=username).first()
        if user is None:
            print(f"ERROR: No user with username '{username}' found in the database.")
            print("       Make sure the user has signed up first, then re-run this script.")
            sys.exit(1)

        if user.is_admin:
            print(f"'{username}' is already an admin. Nothing changed.")
            sys.exit(0)

        user.is_admin = True
        db.session.commit()
        print(f"✓ Success! '{username}' ({user.email}) has been granted admin privileges.")
        print("  Log out and log back in for the Admin Panel link to appear in the navbar.")


if __name__ == '__main__':
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(1)

    make_admin(sys.argv[1])
