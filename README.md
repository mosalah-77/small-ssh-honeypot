# small-ssh-honeypot

A fake SSH server in Python. It answers like a real Ubuntu server and records every username and password a client tries. A few weak passwords "work" and drop the attacker into a fake shell, which records every command they type and runs none of them.

![The dashboard: totals, the most common usernames, passwords, tools and commands, and a live feed of logins and commands](docs/dashboard.png)

This is a learning project. It listens on 127.0.0.1 only, so nothing outside your own computer can reach it. I built it with AI assistance, which I describe [below](#how-i-built-it).

## What it does

When something connects, the honeypot:

1. Logs the address it came from.
2. Completes a real SSH handshake and introduces itself as `OpenSSH_9.6p1 Ubuntu`.
3. Logs the client's version string, which often names the tool a bot is using.
4. Logs each username and password the client tries.
5. Refuses wrong passwords, and hangs up after 6 of them on one connection, as OpenSSH does by default.
6. Accepts a short list of weak passwords such as `123456`, `root` and `admin`, then shows an Ubuntu prompt.
7. Logs every command typed at that prompt, or sent as a one-off with `ssh host <command>`, and prints a believable answer. `whoami`, `id`, `uname -a` and a few others get real-looking output. Anything else gets `command not found`.

Nothing an attacker types is ever executed. The fake shell looks each command up in a small table in [`honeypot.py`](honeypot.py) and prints text back.

Each event is one line of JSON in `honeypot.jsonl`:

```json
{"time": "2026-11-26T14:32:19+00:00", "event": "client", "ip": "127.0.0.1", "version": "SSH-2.0-OpenSSH_10.3"}
{"time": "2026-11-26T14:32:19+00:00", "event": "login", "ip": "127.0.0.1", "user": "root", "password": "root", "success": true}
{"time": "2026-11-26T14:32:19+00:00", "event": "command", "ip": "127.0.0.1", "user": "root", "command": "whoami"}
```

The terminal shows the same events as plain lines while it runs.

## What is worth a look

- **It passes for a real server.** `nmap -sV` reports it as `OpenSSH 9.6p1 Ubuntu 3ubuntu13.5 (Ubuntu Linux; protocol 2.0)`, and the fake shell's `uname -a` matches that Ubuntu release.
- **It fools a brute-force tool.** Hydra run against it reports the weak passwords as valid logins, so an attacker's tooling thinks it got in.
- **Only your own machine can reach it.** It binds to `127.0.0.1`, not `0.0.0.0`, so the operating system never hands it traffic from your Wi-Fi or the internet.
- **The dashboard can't be turned against you.** Attacker text goes into the page as text, never as HTML, so the password `<img src=x onerror=alert(1)>` in the screenshot shows up as those characters and runs nothing. The page only runs its own script file (a Content Security Policy of `default-src 'self'`), the server only hands out four named files, and it refuses any request whose Host header isn't `127.0.0.1` or `localhost`, which stops another website from reaching it through DNS rebinding.
- **Nothing typed runs.** The shell has no `subprocess`, no `os.system` and no `eval`. It only looks commands up in a table.
- **Attacker input can't fake a log entry.** The JSON log escapes newlines, and the terminal prints attacker text in quotes, so a password or command full of newlines or terminal escape codes stays on its own line.
- **It is hard to tie up.** A shell line is capped at 4,096 characters, a silent shell is dropped after 5 minutes, and each connection gets its own thread, so one stuck client doesn't block the rest.
- **The host key never leaves your machine.** It's generated on first run with owner-only permissions, and `.gitignore` keeps it and the logs out of git.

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

The first run creates `host_key`, the server's identity. Leave it running and watch the events print. Stop it with Ctrl+C.

For the dashboard, run this from the project folder in a second terminal, then open http://127.0.0.1:8080. It only uses Python's standard library.

```sh
python dashboard.py
```

It shows the totals, the most common usernames, passwords, tools and commands, and a live feed of logins and commands. It refreshes every 2 seconds and shows times in your own time zone. The log itself is in UTC.

## Attack it yourself

Open a second terminal for each of these.

Guess passwords the way a person would:

```sh
ssh -o UserKnownHostsFile=/dev/null -p 2222 root@127.0.0.1
```

Type `yes` to the host key question. A wrong password is refused. `ssh` gives up after 3 prompts on its own, and `-o NumberOfPasswordPrompts=10` lets you see the server cut you off at 6. Type `123456` and you're in the fake shell. Try `whoami`, `uname -a`, `ls`, then `exit`. The `UserKnownHostsFile` option stops the fake key from being saved to your real `~/.ssh/known_hosts`.

Brute-force it the way a bot would, with [Hydra](https://github.com/vanhauser-thc/thc-hydra) (`brew install hydra`). Put a few usernames in `users.txt` and a few passwords in `passwords.txt`, one per line, then:

```sh
hydra -L users.txt -P passwords.txt -s 2222 -t 4 ssh://127.0.0.1
```

See what a scanner sees (`brew install nmap`):

```sh
nmap -sV -p 2222 127.0.0.1
```

Check that it is local only:

```sh
lsof -nP -iTCP:2222 -sTCP:LISTEN
```

The address column should say `127.0.0.1:2222`. If it says `*:2222`, every network your machine is on can reach it.

## Read the results in the terminal

```sh
python stats.py
```

This prints the number of attempts and how many were accepted, then the top usernames, passwords, attacking tools, commands typed and addresses. After a Hydra run, the tools list is where it shows up, as `SSH-2.0-libssh`, next to the `SSH-2.0-OpenSSH` of a person using `ssh`.

## Test it

```sh
python test_honeypot.py
```

The test runs a copy of the honeypot on port 2299 in a temporary folder, so it doesn't touch your log or a honeypot you already have running. It checks that a wrong password is refused, that the server hangs up after 6 wrong passwords, that a weak password gets in and a one-off command gets a fake answer, that the interactive shell echoes and answers, and that all of it lands in the JSON log. It prints `ok: ...` when everything passes.

## Putting it on the internet

I only run it on 127.0.0.1. To catch real attacks you would run it on a throwaway cloud server with nothing else on it, change `HOST` to `"0.0.0.0"`, and forward port 22 to 2222. Run it as an account with no other access, rotate the log, and reach the dashboard through `ssh -L 8080:127.0.0.1:8080` rather than opening port 8080. Don't do that on a home network or a computer you use, check your provider's rules first, and never try a captured password anywhere.

## Limits

- A username or password that isn't valid UTF-8 makes paramiko drop the connection before the honeypot sees it, so that attempt isn't logged.
- Any website you visit can send a request to port 2222, which shows up as a `connect` line with no login. It can't do more than that.
- It only records password logins. A client that only offers SSH keys connects and leaves without a `login` line.
- The fake shell knows a handful of commands. A person poking around would notice quickly: `cat` and the other file readers say every file is missing, `cd` goes nowhere, arrow keys do nothing, and `wget` or `curl` print nothing and download nothing. [Cowrie](https://github.com/cowrie/cowrie) fakes a full file system for that.
- Commands chained with `;` or `&&` are logged as one line and usually answered with `command not found`.
- It offers only an RSA host key. A careful scanner could notice that a modern OpenSSH would also offer Ed25519.
- The dashboard re-reads the whole log every 2 seconds. That's fine for thousands of lines and will get slow for millions.
- There is no cap on connections, and the log grows forever. That's fine on 127.0.0.1 and not fine on a public server.

## How I built it

I wanted a small security project I could run and explain. I chose paramiko over a plain socket version, because only a real SSH handshake gets far enough to see passwords, and I set the rule that it stays on 127.0.0.1 so nothing on my network is exposed. I then decided how far to take the decoy: a fake shell behind weak passwords, OpenSSH's 6-try limit, a JSON log, a stats script and a dashboard, and I set the dashboard's look. Claude wrote the code, the test and the first draft of this README. I tested it on my own Mac by logging in with `ssh` and using the fake shell.

I have not chosen a licence yet.
