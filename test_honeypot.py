"""Starts the honeypot, tries one login, and checks it was refused and logged.
Run: python test_honeypot.py"""
import socket
import subprocess
import sys
import time

import paramiko

from honeypot import HOST, PORT

proc = subprocess.Popen([sys.executable, "honeypot.py"], stderr=subprocess.PIPE, text=True)
try:
    for _ in range(50):  # first run generates the host key, give it a few seconds
        try:
            socket.create_connection((HOST, PORT), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(HOST, PORT, username="root", password="hunter2",
                       look_for_keys=False, allow_agent=False)
        sys.exit("FAIL: the honeypot let a login through")
    except paramiko.AuthenticationException:
        pass
    finally:
        client.close()
    time.sleep(0.5)
finally:
    proc.terminate()

output = proc.communicate()[1]
assert "user='root' password='hunter2'" in output, output
print("ok: login refused and logged")
