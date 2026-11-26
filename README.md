# small-ssh-honeypot

A fake SSH server in under 100 lines of Python. It answers like a real Ubuntu server, records every username and password a client tries, and refuses all of them.

This is a learning project. It listens on 127.0.0.1 only, so nothing outside your own computer can reach it. I built it with AI assistance, which I describe [below](#how-i-built-it).

## What it does

When something connects, the honeypot:

1. Logs the address it came from.
2. Completes a real SSH handshake and introduces itself as `OpenSSH_9.6p1 Ubuntu`.
3. Logs the client's version string, which often names the tool a bot is using.
4. Logs each username and password the client tries, and answers "permission denied" every time.
5. Hangs up after 60 seconds, or sooner if the client gives up.

There is no shell behind it. `check_auth_password` in [`honeypot.py`](honeypot.py) fails every attempt, so no password can ever work.

A login attempt looks like this in `honeypot.log`:

```
2026-11-26 16:11:47,109 connect ip=127.0.0.1 port=63753
2026-11-26 16:11:47,112 client ip=127.0.0.1 version='SSH-2.0-OpenSSH_10.3'
2026-11-26 16:11:47,414 login ip=127.0.0.1 user='admin' password='admin123'
```

## What is worth a look

- **It passes for a real server.** `nmap -sV` reports it as `OpenSSH 9.6p1 Ubuntu 3ubuntu13.5 (Ubuntu Linux; protocol 2.0)`. That comes from the one `BANNER` line.
- **Only your own machine can reach it.** It binds to `127.0.0.1`, not `0.0.0.0`, so the operating system never hands it traffic from your Wi-Fi or the internet.
- **Attacker input can't fake a log entry.** Usernames and passwords are written with `%r`, so a password containing a newline is logged as `'\n'` inside quotes and can't start a line of its own.
- **Port scanners don't take it down.** Each connection gets its own thread. A client that drops halfway through the handshake ends that thread and nothing else.
- **The host key never leaves your machine.** It's generated on first run with owner-only permissions, and `.gitignore` keeps it and the log out of git.

## Run it

Tested on macOS with Python 3.14.

```sh
git clone https://github.com/mosalah-77/small-ssh-honeypot.git
cd small-ssh-honeypot
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python honeypot.py
```

The first run creates `host_key`, the server's identity. Leave it running. Each event prints in the terminal and is saved to `honeypot.log`. Stop it with Ctrl+C.

## Attack it yourself

Open a second terminal.

Log in as an attacker would:

```sh
ssh -o UserKnownHostsFile=/dev/null -p 2222 root@127.0.0.1
```

Type `yes` to the host key question, then any password. `ssh` asks three times and gives up, and all three guesses show up in the log. The `UserKnownHostsFile` option stops the fake key from being saved to your real `~/.ssh/known_hosts`.

See what a scanner sees (install with `brew install nmap` or your package manager):

```sh
nmap -sV -p 2222 127.0.0.1
```

Check that it is local only:

```sh
lsof -nP -iTCP:2222 -sTCP:LISTEN
```

The address column should say `127.0.0.1:2222`. If it says `*:2222`, every network your machine is on can reach it.

## Test it

Stop the honeypot first, then:

```sh
python test_honeypot.py
```

The test starts the honeypot, logs in with a wrong password, and checks that the login was refused and recorded. It prints `ok: login refused and logged`.

## Putting it on the internet

I only run it on 127.0.0.1. To catch real attacks you would run it on a throwaway cloud server with nothing else on it, change `HOST` to `"0.0.0.0"`, and forward port 22 to 2222. Don't do that on a home network or a computer you use, check your provider's rules first, and never try a captured password anywhere.

## Limits

- It only records password logins. A client that only offers SSH keys connects and leaves without a `login` line.
- It shows what attackers guess, not what they would do once inside. [Cowrie](https://github.com/cowrie/cowrie) fakes a whole shell for that.
- It offers only an RSA host key. A careful scanner could notice that a modern OpenSSH would also offer Ed25519.
- There is no cap on connections, and the log grows forever. That's fine on 127.0.0.1 and not fine on a public server.

## How I built it

I wanted a small security project I could run and explain. I chose paramiko over a plain socket version, because only a real SSH handshake gets far enough to see passwords, and I set the rule that it stays on 127.0.0.1 so nothing on my network is exposed. Claude wrote the code, the test and the first draft of this README.

I have not chosen a licence yet.
