"""Summarises honeypot.jsonl: who knocked, what they guessed, what they typed.
Run: python stats.py"""
import json
import sys
from collections import Counter
from pathlib import Path

LOG_FILE = Path(__file__).parent / "honeypot.jsonl"
if not LOG_FILE.exists():
    sys.exit("No honeypot.jsonl yet. Run honeypot.py and attack it first.")

events = []
for line in LOG_FILE.open():
    try:
        events.append(json.loads(line))
    except json.JSONDecodeError:
        pass  # a line the honeypot is still writing
logins = [e for e in events if e["event"] == "login"]


def top(title, values, n=10):
    print(f"\n{title}")
    for value, count in Counter(values).most_common(n):
        print(f"{count:6}  {value!r}")


addresses = len({e["ip"] for e in logins})
print(f"{len(logins)} login attempts from {addresses} address{'' if addresses == 1 else 'es'}, "
      f"{sum(e['success'] for e in logins)} accepted")
top("Usernames", (e["user"] for e in logins))
top("Passwords", (e["password"] for e in logins))
top("Tools (client version)", (e["version"] for e in events if e["event"] == "client"))
top("Commands typed", (e["command"] for e in events if e["event"] == "command"))
top("Addresses", (e["ip"] for e in logins))
