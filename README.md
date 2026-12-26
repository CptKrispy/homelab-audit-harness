# homelab-audit-harness

Read-only evidence collection for a small home network: Linux hosts, an OPNsense firewall,
a Tailscale tailnet and, on request, the devices on each subnet. Each run produces a dated
folder of raw output and a manifest that accounts for every file in it. Judging what the
evidence means is a separate job, done later by a person or a language model.

Status: collection, findings and comparing runs work. Summaries of ssh-audit and testssl
output, and validating written reports, are planned.

## How "read-only" is enforced

- **Linux hosts:** a dedicated account whose SSH key can run one root-owned script,
  `collectors/linux.sh`, and nothing else. Sudo allows that script with no arguments. The
  script does run as root, so the guarantee rests on reviewing it. Its hash is compared with
  this repo's copy on every run.
- **OPNsense:** an API user with a few viewing privileges plus "Deny config write". The
  config export is never requested, because it is full of keys and password hashes.
- **Tailscale:** an OAuth client with read scopes only.
- **Scanning** happens only with `--scan`, without root, against devices the firewall already
  knows about and only inside the configured subnets. Fragile devices get a slow, light scan.

## Use

Needs Python 3.11 or newer (standard library only), plus nmap, ssh-audit and testssl.sh for
`--scan`. Copy `examples/inventory.example.toml` to `~/.config/homelab-audit/inventory.toml`
and edit it there.

    python3 collect.py                    # hosts, firewall, tailnet
    python3 collect.py --scan             # the same, plus the network scan
    python3 collect.py --only tailscale   # one source

| Exit | Folder | Meaning |
|---|---|---|
| 0 | `TIMESTAMP` | complete |
| 1 | `TIMESTAMP` | incomplete: the manifest says what failed |
| 3 | `QUARANTINED-TIMESTAMP` | something looks like a secret; do not share it |
| | `TIMESTAMP.partial` | interrupted |

## Findings

    python3 findings.py                   # newest finished run, compared with the one before

Prints JSON: findings with a severity and a pointer to the evidence, what is new, what is no
longer found, what could not be rechecked, and what changed (devices, ports, containers,
keys, accounts). Code decides all of this. Whoever explains it, human or model, adds nothing.
Severities are a starting point for a home network, not a standard.

**Reachability.** Listening on every interface is a setting; answering is a fact. With
`[[reach.paths]]` in the inventory, each run opens a TCP connection to every port a host
reported listening, over each path (home network, tailnet), and closes it without sending
anything. Only the inventory's own hosts are tested, and only ports they reported. The
findings then say which services answer anyone at home and which answer only over the
tailnet. Away from home, the home test is skipped and reported as not collected, never as
closed.

**Unnamed devices.** Once the inventory's `[devices]` names anything, every device it
doesn't name (and the tailnet doesn't either) becomes a question, with clues: the maker of
its network chip (from the firewall, or nmap's offline prefix list, so a MAC never leaves
the machine), whether its MAC is random, what it calls out to and on which ports, what it
offers, and the name it announces over mDNS. Clues, not a verdict: any device chooses its
own name and ports. The mDNS step asks the local network one standard question.

**Risk register.** `~/.config/homelab-audit/accepted.toml` (see
`examples/accepted.example.toml`) lists findings the owner chose to live with: who, why,
when, and a review date. Accepted findings are still reported, marked as accepted. After
the review date they count as unaccepted again. With `covers`, anything new in a finding
breaks its acceptance. Entries without a reason or a review date are refused.

## Untrusted input

Hostnames, banners and page titles are chosen by whatever is plugged in. They are stored
exactly as received, never passed to a shell, and an address must parse as an IP address
before it can become a command argument. Anything that reads a run should treat its contents
as data, never as instructions.

## Keeping real data out of this repo

Run output, inventory and credentials live outside the repo. As a backstop, git hooks refuse
any IP, MAC or email address not reserved for documentation, and any name on a private
denylist. They check staged files, commit messages, author details and, before a push, every
commit about to be published. Turn them on in each clone, and create the denylist (without
one, every commit is refused):

    git config core.hooksPath hooks
    $EDITOR ~/.config/homelab-audit/denylist

## Tests

    python3 -m unittest
