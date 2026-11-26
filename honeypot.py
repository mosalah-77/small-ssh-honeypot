"""A tiny SSH honeypot. It completes a real SSH handshake, records every
username and password a client tries, and refuses them all. Nobody gets a shell."""
import logging
import socket
import threading
from pathlib import Path

import paramiko

HOST = "127.0.0.1"  # loopback only: no other machine can reach this port
PORT = 2222
HERE = Path(__file__).parent
KEY_FILE = HERE / "host_key"
LOG_FILE = HERE / "honeypot.log"
BANNER = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"  # what a stock Ubuntu server announces

log = logging.getLogger("honeypot")


class Decoy(paramiko.ServerInterface):
    def __init__(self, ip):
        self.ip = ip

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        # %r quotes the values, so a newline in a password can't forge a log line
        log.info("login ip=%s user=%r password=%r", self.ip, username, password)
        return paramiko.AUTH_FAILED


def handle(conn, addr, key):
    ip, port = addr[0], addr[1]
    log.info("connect ip=%s port=%s", ip, port)
    transport = paramiko.Transport(conn)
    transport.local_version = BANNER
    transport.add_server_key(key)
    try:
        transport.start_server(server=Decoy(ip))
        log.info("client ip=%s version=%r", ip, transport.remote_version)
        transport.join(60)  # let the client keep guessing, then hang up
    except (paramiko.SSHException, EOFError, OSError):
        pass  # port scanners and broken clients drop out mid-handshake
    finally:
        transport.close()


def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(message)s",
        handlers=[logging.FileHandler(LOG_FILE), logging.StreamHandler()],
    )
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)

    if not KEY_FILE.exists():
        paramiko.RSAKey.generate(2048).write_private_key_file(str(KEY_FILE))
    key = paramiko.RSAKey(filename=str(KEY_FILE))

    with socket.create_server((HOST, PORT)) as server:
        log.info("listening on %s:%s", HOST, PORT)
        while True:
            conn, addr = server.accept()
            threading.Thread(target=handle, args=(conn, addr, key), daemon=True).start()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
