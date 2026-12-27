# Security

## Reporting a problem

Please report security problems privately, through GitHub's private vulnerability reporting:
the **Security** tab of this repository, then **Report a vulnerability**. Please don't open a
public issue for anything that could help someone misuse the tool.

Useful things to include: what you found, how to reproduce it, and what it would let someone
do. This is a one-person project, so replies may take a few days.

## In scope

- The harness code: collection, findings, the leak check and the git hooks.
- The collector (`collectors/linux.sh`) and the installers in `deploy/`, especially anything
  that lets the audit key or sudo rule do more than run the one read-only collector.
- Ways a device on the scanned network could make the harness run a command, write outside
  its run folder, or hide a finding.

Out of scope: the security of OPNsense, Tailscale, Lynis, nmap, ssh-audit or testssl
themselves (report those to their projects), and findings about your own network.

## Use it only on networks you own

This tool scans and inspects networks and hosts. Point it only at networks and machines you
own, or that you have written permission to test. Scanning someone else's network without
permission may be illegal where you live.
