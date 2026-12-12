"""Set up sign-in for people, once each. Run it yourself at this computer.

    python enroll.py user_1 moderator_1 auditor_1 auditor_2
    python enroll.py --reset auditor_1        # lost phone or forgotten passphrase

For each person: choose a passphrase (typing is hidden), add the key shown to an
authenticator app ("enter a setup key", time-based), then type the code the app
shows. Nothing is saved until that code matches.

Whoever can run this script and write to this folder can reset accounts, so this
is protection for the web interface, not against someone who controls the machine.
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys
import time

from mot.accounts import AccountStore, AuthError, matching_step, new_secret
from mot.ui_api import PEOPLE

ACCOUNTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "accounts.json")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("people", nargs="+", choices=list(PEOPLE))
    ap.add_argument("--reset", action="store_true", help="replace an existing account")
    a = ap.parse_args()
    store = AccountStore(ACCOUNTS)
    for person in a.people:
        if person in store.people() and not a.reset:
            print(f"{person}: already set up (use --reset to replace it)")
            continue
        print(f"\n=== {person} ({PEOPLE[person]}) ===")
        first = getpass.getpass("New passphrase (10+ characters): ")
        if getpass.getpass("Type it again: ") != first:
            sys.exit("The two passphrases differ. Nothing was saved for this person.")
        secret = new_secret()
        print("\nIn your authenticator app choose 'Enter a setup key' (type: time-based):")
        print(f"  Account: MeaningOnTrial {person}")
        print("  Key:     " + " ".join(secret[i:i + 4] for i in range(0, len(secret), 4)))
        step = matching_step(secret, input("Code the app shows now: "), time.time())
        if step is None:
            sys.exit("That code does not match. Nothing was saved; check your phone's clock and try again.")
        try:
            store.enroll(person, first, secret, used_step=step)    # this code is spent
        except AuthError as e:
            sys.exit(str(e))
        os.system("cls" if os.name == "nt" else "clear")          # do not leave the key on screen
        print(f"{person} is set up.")


if __name__ == "__main__":
    try:
        main()
    except AuthError as e:
        sys.exit(str(e))
