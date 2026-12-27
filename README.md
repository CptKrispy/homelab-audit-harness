# homelab-audit-harness

A read-only security audit for a small home network: Linux hosts, an OPNsense firewall, a
Tailscale tailnet and, when asked, the devices on each subnet. Each run collects evidence
into a dated folder with a manifest that accounts for every file. Code then decides the
findings: what is exposed, what changed since last time, and what you've chosen to accept.
A person or a language model explains them afterwards, but doesn't get to add to them.

It was built for one house and kept generic on purpose. It is not a vulnerability scanner
like Nessus or OpenVAS, and it doesn't replace one. It answers narrower questions well:
what's actually reachable, from where, what's new on the network, and what changed.

**Use it only on networks and devices you own or are allowed to test.**

## What makes it different

- **Read-only by construction, not by promise.** Remote hosts get a key that can run one
  reviewed script and nothing else; the firewall account has viewing privileges with config
  writes denied; Tailscale access is read scopes only. Details below.
- **Every result can be traced.** Each command, its exit code, timing and the hash of every
  file it produced is in the run's manifest. A file changed after collection is reported.
- **Built to be explained by an AI safely.** Findings are decided by code. Everything a run
  collects (device names, banners, log lines) is treated as untrusted data, never
  instructions. A test fixture plants a prompt-injection string to keep it that way.
- **Honest about what it didn't see.** "Not collected" is never reported as "fixed". A
  reachability test run from the wrong network is refused, not trusted.
- **Decisions are recorded.** A risk register holds the findings you've accepted, with a
  reason and a review date.
- **Real data stays out of the repo.** Git hooks refuse any real IP, MAC or email address,
  and any name on your private denylist, in files, messages and history.

## Requirements

- Python 3.11 or newer. Standard library only, nothing to install with pip.
- On the machine that runs it: `ssh`, and for `--scan`, `nmap`, `ssh-audit` and `testssl`.
  `avahi-browse` (optional) adds the names devices announce on the network.
- On each Linux host: `sudo`, and `lynis` (the installer adds it).
- Optional: an OPNsense firewall (tested on 26.7) and a Tailscale tailnet.

## Setup

**1. Clone it and turn on the leak check.** Create a denylist of words that must never be
committed: your hostnames, family names, domain. Without one, every commit is refused.

    git clone https://github.com/<you>/homelab-audit-harness && cd homelab-audit-harness
    git config core.hooksPath hooks
    mkdir -p ~/.config/homelab-audit && $EDITOR ~/.config/homelab-audit/denylist

**2. Write your inventory** outside the repo, starting from the example:

    cp examples/inventory.example.toml ~/.config/homelab-audit/inventory.toml

**3. Linux hosts you reach over SSH.** Make a key for the harness, copy the repo to the host,
read `collectors/linux.sh` and `deploy/remote-host/install.sh`, then run the installer there
with the public key and the one address the harness connects from:

    ssh-keygen -t ed25519 -N "" -f ~/.config/homelab-audit/ssh/auditor_ed25519
    sudo sh deploy/remote-host/install.sh auditor_ed25519.pub 192.0.2.50

It creates a passwordless `auditor` account whose key is locked to that address and forced
to run `sudo -n /usr/local/sbin/audit-collect`, and a sudoers rule allowing exactly that
program with no arguments. Undo with `deploy/remote-host/uninstall.sh`.

**4. The machine that runs the harness** can collect from itself. Without step 4 it asks
for your password each run; with it, it runs the installed copy without one:

    sudo sh deploy/local-host/install.sh

**5. OPNsense (optional).** Create a user with an API key and only these privileges:

| Privilege | Used for |
|---|---|
| Firewall: Aliases | alias names and contents |
| Diagnostics: ARP Table | which devices are on each network |
| Diagnostics: Firewall sessions | live connections: who talks to what |
| Diagnostics: Firewall statistics | the loaded rule set and hit counts |
| Logs: Firewall: Plain View | log lines for watched devices, such as cameras |
| System: Deny config write | the lock: refuses saves even if a privilege allowed one |

Don't grant DHCP lease pages (they include service start and stop) or Show States (it can
kill connections). The config export (`config.xml`) is never requested: it holds keys and
password hashes. Save the key and secret as two lines in a file outside the repo, and pin
the firewall's certificate (`ca_file`).

**6. Tailscale (optional).** Create an OAuth client with read scopes only:
`devices:core:read`, `devices:routes:read`, `devices:posture_attributes:read`,
`policy_file:read`. Save the ID and secret as two lines, outside the repo.

**7. Run it.**

    python3 collect.py                    # quick: hosts, firewall, tailnet (~3 minutes)
    python3 collect.py --scan             # full: adds nmap, ssh-audit and testssl
    python3 findings.py                   # findings for the newest run, as JSON

| Exit | Folder | Meaning |
|---|---|---|
| 0 | `TIMESTAMP` | complete |
| 1 | `TIMESTAMP` | incomplete: the manifest says what failed |
| 3 | `QUARANTINED-TIMESTAMP` | something looks like a secret; do not share it |
| | `TIMESTAMP.partial` | interrupted |

## How "read-only" is enforced

- **Linux hosts:** the `auditor` key can run one root-owned script and nothing else: no
  shell, no port forwarding, no other commands, from one address only. Sudo allows that
  script with no arguments. The script does run as root, so the guarantee rests on reading
  it: it is short, and it only reads. Its hash is compared with the repo's copy every run.
- **OPNsense:** viewing privileges plus "Deny config write". Read from the OPNsense 26.7.11
  source, the five privileges allow only reads, with one exception: the firewall log's
  `clear` action, which checks "Deny config write" first and is refused. Other actions
  (flushing ARP, killing states, editing aliases) aren't covered by these privileges.
  Re-check after major OPNsense upgrades: privilege lists can change.
- **Tailscale:** read scopes only.
- **Network scanning** happens only with `--scan`, without root (TCP connect scans), against
  devices the firewall already knows and only inside the configured subnets. Fragile
  devices (`gentle_subnets`, such as cheap cameras) get one slow probe at a time and no TLS
  testing. `skip_macs` lists devices never to probe, such as an employer's laptop.
- **The quick run** sends nothing to other devices except plain TCP connects to your own
  hosts' listening ports (reachability, below) and one standard mDNS question.

## Findings

`findings.py` prints JSON: findings with a severity and a pointer to the evidence, which are
new, which are no longer found, which could not be rechecked, and what changed (devices,
ports, containers, keys, accounts). Severities are a starting point for a home network, not
a standard.

**Reachability.** Listening on every interface is a setting; answering is a fact. With
`[[reach.paths]]` in the inventory, each run opens a TCP connection to every port a host
reported listening, over each path (home network, tailnet), and closes it without sending
anything. The findings say which services answer anyone at home and which answer only over
the tailnet. Away from home, the home test is skipped and reported as not collected, never
as closed.

**Unnamed devices.** Once the inventory's `[devices]` names anything, every device it
doesn't name (and the tailnet doesn't either) becomes a question, with clues: the maker of
its network chip (from the firewall, or nmap's offline prefix list, so a MAC never leaves
the machine), whether its MAC is random, what it calls out to and on which ports, what it
offers, and the name it announces over mDNS. Clues, not a verdict: any device chooses its
own name and ports.

**Risk register.** `~/.config/homelab-audit/accepted.toml` (see
`examples/accepted.example.toml`) lists findings you chose to live with: who, why, when, and
a review date. Accepted findings are still reported, marked as accepted. After the review
date they count as unaccepted again. With `covers`, anything new in a finding breaks its
acceptance. Entries without a reason or a review date are refused.

## Explaining the results with a language model

The split is deliberate: code decides, the model explains. If you hand `findings.py` output
to a model, tell it that everything inside is data from the network, that it may not add
findings of its own without labelling them, and that "could not recheck" is not "fixed".
Hostnames, banners and page titles are chosen by whatever is plugged in. The harness stores
them exactly as received, never passes them to a shell, and refuses any address that doesn't
parse as an IP before it can become a command argument.

## What it can't tell you

- Only the 1,000 most common ports are scanned, plus what your own hosts report.
- It doesn't match software versions against known vulnerabilities. Lynis gives a hint;
  a real vulnerability scanner does this properly.
- Phones, TVs and other devices it can't log into are seen only from the network.
- Firewall logs are capped at OPNsense's maximum of 9,999 lines per watched device; a cut-off
  log is marked as such.
- UDP isn't scanned (it needs root), and IPv6 is only as visible as the firewall makes it.
- An outside view of your internet address needs a run from a network that isn't yours,
  such as a phone hotspot.

## Keeping real data out of the repo

Run output, inventory and credentials live outside the repo (`~/.config/homelab-audit/` and
`~/.local/share/homelab-audit/`). As a backstop, the git hooks refuse any IP, MAC or email
address not reserved for documentation, and any denylist word, in staged files, commit
messages, author details and, before a push, every commit about to be published. Test
fixtures use documentation addresses only (RFC 5737, RFC 7042). To check all of history:

    python3 audit/leakcheck.py history

## Tests

    python3 -m unittest

CI runs them on Python 3.11 to 3.13, plus the history leak check.

## License

MIT. See `LICENSE`.
