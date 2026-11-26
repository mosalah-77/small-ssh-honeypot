"""A small SSH honeypot. It pretends to be an Ubuntu server, records every
username and password tried, lets a few weak passwords "in" to a fake shell,
and records every command typed there. Nothing typed is ever run."""
import json
import logging
import os
import socket
import threading
from datetime import datetime, timezone
from pathlib import Path

import paramiko

HOST = "127.0.0.1"  # loopback only: no other machine can reach this port
PORT = int(os.environ.get("HONEYPOT_PORT", "2222"))
HERE = Path(__file__).parent
KEY_FILE = HERE / "host_key"
LOG_FILE = HERE / "honeypot.jsonl"
BANNER = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"  # what Ubuntu 24.04 announces
MAX_TRIES = 6  # OpenSSH's default MaxAuthTries: hang up after 6 wrong passwords
WEAK_PASSWORDS = {"123456", "12345678", "password", "admin", "root", "toor"}
IDLE_TIMEOUT = 300  # seconds a fake shell can sit silent before we hang up

MOTD = "Welcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-48-generic x86_64)\r\n\r\n"
UNAME = ("Linux ubuntu 6.8.0-48-generic #48-Ubuntu SMP PREEMPT_DYNAMIC "
         "Fri Sep 27 14:04:52 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux")
READERS = {"cat", "head", "tail", "less", "more"}  # file readers: every file is "missing"
SILENT = {"cd", "export", "unset", "clear", "history", "wget", "curl", "chmod", "rm", "mkdir", "touch"}

_log_lock = threading.Lock()


def event(kind, **fields):
    """One JSON line in the log file, one readable line in the terminal."""
    record = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": kind, **fields}
    with _log_lock, LOG_FILE.open("a") as f:
        f.write(json.dumps(record) + "\n")
    # !r quotes attacker text, so newlines or terminal escape codes can't fake a line
    print(record["time"], kind, " ".join(f"{k}={v!r}" for k, v in fields.items()), flush=True)


def reply(command, user):
    """What the fake shell prints back. Nothing is ever executed."""
    uid = 0 if user == "root" else 1000
    known = {
        "": "",
        "whoami": user,
        "id": f"uid={uid}({user}) gid={uid}({user}) groups={uid}({user})",
        "pwd": "/root" if user == "root" else f"/home/{user}",
        "hostname": "ubuntu",
        "uname": "Linux",
        "uname -a": UNAME,
        "ls": "",
    }
    if command in known:
        return known[command]
    word = command.split()[0]
    if word == "echo":
        return command[5:]
    if word in SILENT:
        return ""
    if word in READERS and len(command.split()) > 1:
        return f"{word}: {command.split()[1]}: No such file or directory"
    return f"{word}: command not found"


class Decoy(paramiko.ServerInterface):
    def __init__(self, ip, transport):
        self.ip = ip
        self.transport = transport
        self.tries = 0
        self.user = None
        self.command = None  # set by "ssh host <command>", None for an interactive shell
        self.ready = threading.Event()

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        self.tries += 1
        success = password in WEAK_PASSWORDS
        event("login", ip=self.ip, user=username, password=password, success=success)
        if success:
            self.user = username
            return paramiko.AUTH_SUCCESSFUL
        if self.tries >= MAX_TRIES:
            event("too_many_tries", ip=self.ip)
            self.transport.close()
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_shell_request(self, channel):
        self.ready.set()
        return True

    def check_channel_exec_request(self, channel, command):
        self.command = command.decode(errors="replace")
        self.ready.set()
        return True


def run_command(chan, decoy):
    """Answers a one-off command such as: ssh root@host uname -a"""
    event("command", ip=decoy.ip, user=decoy.user, command=decoy.command)
    out = reply(decoy.command.strip(), decoy.user)
    if out:
        chan.sendall(out + "\n")


def fake_shell(chan, decoy):
    """A prompt that echoes keystrokes, logs each line and prints a canned answer."""
    user = decoy.user
    prompt = f"{user}@ubuntu:~{'#' if user == 'root' else '$'} "
    chan.settimeout(IDLE_TIMEOUT)
    chan.sendall(MOTD + prompt)
    line = ""
    while True:
        data = chan.recv(1024).decode(errors="replace")
        if not data:
            return
        if data.startswith("\x1b"):
            continue  # arrow keys and other escape sequences: not emulated
        for ch in data:
            if ch == "\r":
                command, line = line.strip(), ""
                chan.sendall("\r\n")
                if command:
                    event("command", ip=decoy.ip, user=user, command=command)
                if command in ("exit", "logout"):
                    return
                out = reply(command, user)
                chan.sendall((out + "\r\n" if out else "") + prompt)
            elif ch in "\x7f\x08":  # backspace
                if line:
                    line = line[:-1]
                    chan.sendall("\b \b")
            elif ch == "\x03":  # Ctrl+C
                line = ""
                chan.sendall("^C\r\n" + prompt)
            elif ch == "\x04" and not line:  # Ctrl+D on an empty line
                return
            elif ch.isprintable() and len(line) < 4096:  # cap so nobody can fill memory
                line += ch
                chan.sendall(ch)


def handle(conn, addr, key):
    ip = addr[0]
    event("connect", ip=ip, port=addr[1])
    transport = paramiko.Transport(conn)
    transport.local_version = BANNER
    transport.add_server_key(key)
    decoy = Decoy(ip, transport)
    try:
        transport.start_server(server=decoy)
        event("client", ip=ip, version=transport.remote_version)
        chan = transport.accept(60)  # a channel only opens after a weak password got in
        if chan and decoy.ready.wait(10):
            if decoy.command is None:
                fake_shell(chan, decoy)
            else:
                run_command(chan, decoy)
            chan.send_exit_status(0)
            chan.close()
            event("logout", ip=ip, user=decoy.user)
            transport.join(5)  # let the client hang up first, the way a real server does
    except (paramiko.SSHException, EOFError, OSError):
        pass  # port scanners, broken clients, idle timeouts
    finally:
        transport.close()


def main():
    logging.getLogger("paramiko").setLevel(logging.CRITICAL + 1)  # its tracebacks are noise here
    os.umask(0o077)  # the log and key are readable by your account only

    if not KEY_FILE.exists():
        paramiko.RSAKey.generate(2048).write_private_key_file(str(KEY_FILE))
    key = paramiko.RSAKey(filename=str(KEY_FILE))

    with socket.create_server((HOST, PORT)) as server:
        print(f"listening on {HOST}:{PORT}, logging to {LOG_FILE.name}", flush=True)
        while True:
            conn, addr = server.accept()
            threading.Thread(target=handle, args=(conn, addr, key), daemon=True).start()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
