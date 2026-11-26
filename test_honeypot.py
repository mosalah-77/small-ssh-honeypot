"""Runs a copy of the honeypot in a temp folder and attacks it four ways:
a wrong password, a stream of wrong passwords, a one-off command, and an
interactive shell session. Then checks the JSON log. Run: python test_honeypot.py"""
import json
import logging
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import paramiko

logging.getLogger("paramiko").setLevel(logging.CRITICAL + 1)  # the cut-off connection is expected

PORT = 2299  # not 2222, so it doesn't clash with a honeypot you already have running
tmp = Path(tempfile.mkdtemp())
shutil.copy(Path(__file__).with_name("honeypot.py"), tmp)
proc = subprocess.Popen([sys.executable, "honeypot.py"], cwd=tmp, stdout=subprocess.DEVNULL,
                        env={**os.environ, "HONEYPOT_PORT": str(PORT)})


def connect(password):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect("127.0.0.1", PORT, username="root", password=password,
                   look_for_keys=False, allow_agent=False)
    return client


try:
    for _ in range(100):  # the first run generates a host key, give it a few seconds
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)

    # 1. a wrong password is refused
    try:
        connect("hunter2").close()
        sys.exit("FAIL: a wrong password got in")
    except paramiko.AuthenticationException:
        pass

    # 2. after 6 wrong passwords on one connection, the server hangs up
    t = paramiko.Transport(("127.0.0.1", PORT))
    t.start_client(timeout=5)
    tries = 0
    try:
        while tries < 10:
            tries += 1
            try:
                t.auth_password("root", f"wrong{tries}")
            except paramiko.AuthenticationException:
                pass
    except (paramiko.SSHException, EOFError, OSError):
        pass
    t.close()
    assert tries <= 7, f"server kept taking passwords ({tries} tries)"

    # 3. a weak password gets in, and a one-off command gets a fake answer
    client = connect("123456")
    _, stdout, _ = client.exec_command("uname -a")
    assert stdout.read().decode().startswith("Linux ubuntu"), "wrong uname output"
    client.close()

    # 4. the interactive shell echoes, answers, and logs
    client = connect("123456")
    shell = client.invoke_shell()
    shell.send("whoami\rexit\r")
    output = b""
    while chunk := shell.recv(1024):
        output += chunk
    client.close()
    assert b"root@ubuntu:~# whoami\r\nroot\r\n" in output, output
    time.sleep(0.5)
finally:
    proc.terminate()
    proc.wait()

events = [json.loads(line) for line in (tmp / "honeypot.jsonl").open()]
shutil.rmtree(tmp)
kinds = [e["event"] for e in events]
assert {"user": "root", "password": "hunter2"}.items() <= next(e for e in events if e["event"] == "login").items()
assert kinds.count("too_many_tries") == 1, kinds
assert [e["command"] for e in events if e["event"] == "command"] == ["uname -a", "whoami", "exit"], events
print("ok: refused, cut off after 6 tries, fake command and shell answered, all logged")
