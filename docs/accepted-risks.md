# Threat model and accepted risks

What this tool could do wrong, what limits that, and what's been knowingly accepted. The
entries use the same fields as the tool's own risk register (`examples/accepted.example.toml`),
plus likelihood, impact and mitigation. Likelihood and impact are judgments for one home
network, not measurements.

**What's being protected:** the audited hosts (root access), the firewall's configuration,
the tailnet, and the run output, which maps the whole network.

**Who might abuse it:** a device on the network (it chooses its own name, banners and log
lines), someone with the harness machine, or a mistake in this code.

## R1. The collector runs as root on each host

- **Risk:** `collectors/linux.sh` runs as root through sudo. A bug in it, or in a tool it
  calls, runs with full privileges. Lynis in particular runs a large amount of code as root.
- **Likelihood:** low. **Impact:** high (root on the host).
- **Mitigation:** the script is short and only reads; sudo allows it with no arguments; the
  SSH key is forced to that one command, restricted (no shell, no forwarding) and limited to
  one source address. Lynis comes from the distribution's package, not from this repo.
  Lynis can be removed and the collector skips it.
- **Owner:** Cptkrispy. **Accepted:** 2026-12-26. **Review:** 2027-06-26.

## R2. The collector hash check catches drift, not a hostile root

- **Risk:** each run compares the collector's hash with the repo's copy, but the collector
  reports its own hash. Someone who is already root on the host could replace the script and
  fake the hash. The check catches accidental change (an edit, a stale install), not an attacker.
- **Likelihood:** low. **Impact:** medium (false evidence from an already-compromised host).
- **Mitigation:** none inside this tool, by design: a compromised root can lie about anything
  it reports. Host compromise has to be caught by other means.
- **Owner:** Cptkrispy. **Accepted:** 2026-12-26. **Review:** 2027-06-26.

## R3. The firewall account depends on OPNsense's permission lists

- **Risk:** the API key's five viewing privileges include one action, clearing the firewall
  log, which "Deny config write" refuses. This rests on OPNsense's own permission code, read
  at version 26.7. A future version could change what a privilege allows.
- **Likelihood:** low. **Impact:** medium (an action on the firewall without config change).
- **Mitigation:** the minimum privileges, plus "Deny config write"; the config export is never
  requested; the certificate is pinned. Re-read the permission lists after major upgrades.
- **Owner:** Cptkrispy. **Accepted:** 2026-12-26. **Review:** 2027-06-26, or after a major
  OPNsense upgrade.

## R4. Credentials at rest on the harness machine

- **Risk:** the SSH key (no passphrase, so runs can be unattended), the OPNsense API key and
  the Tailscale OAuth secret sit in files on the machine that runs the harness. Anyone who
  can read them can read what the harness reads.
- **Likelihood:** medium. **Impact:** medium (read access to the network's details).
- **Mitigation:** files are mode 0600 outside the repo; every credential is read-only; the SSH
  key works from one address only and runs one command. The machine it was built and run on
  uses full-disk encryption (LUKS2), with swap in RAM only, so the credentials can't be read
  from it while it's powered off. Anyone else running it should check the same of theirs.
- **Owner:** Cptkrispy. **Accepted:** 2026-12-26. **Review:** 2027-06-26.

## R5. Run output is sensitive and unencrypted

- **Risk:** a run maps the network: addresses, devices, open ports, firewall rules. A stolen
  run folder is a reconnaissance gift.
- **Likelihood:** low. **Impact:** medium.
- **Mitigation:** run folders are mode 0700 and live outside the repo; a secret scan
  quarantines any run that looks like it holds a credential; the leak check keeps run data
  out of git. Backups of the folder go through restic, which encrypts everything it stores.
- **Owner:** Cptkrispy. **Accepted:** 2026-12-26. **Review:** 2027-06-26.

## R6. Scan output is untrusted input

- **Risk:** device names, banners and log lines are written by whatever is on the network.
  A hostile device could name itself to break a parser, inject a shell command, or instruct a
  language model that reads the results.
- **Likelihood:** medium (anything can join a home Wi-Fi). **Impact:** medium.
- **Mitigation:** values are stored as received, never passed to a shell; an address must
  parse as an IP before it can reach a command line; code decides findings; names that look
  like tricks become findings themselves; tests plant an "ignore previous instructions" name.
  Anyone handing output to a model should tell it the contents are data, not instructions.
- **Owner:** Cptkrispy. **Accepted:** 2026-12-26. **Review:** 2027-06-26.

## R7. Active scanning can disrupt fragile devices

- **Risk:** nmap, ssh-audit and testssl can crash cheap devices (cameras, smart plugs).
- **Likelihood:** low (with the mitigations). **Impact:** low to medium (a device needs a
  restart; a camera misses recording).
- **Mitigation:** scanning only with `--scan`; no root and no raw packets; fragile subnets get
  one slow probe at a time and no TLS testing; `skip_macs` excludes devices that mustn't be
  probed, such as an employer's laptop. The first full scan was run with a camera ping watchdog.
- **Owner:** Cptkrispy. **Accepted:** 2026-12-26. **Review:** 2027-06-26.

## Out of scope

- **A separate AI agent on the same server** isn't reviewed by this tool. Its tools reach the
  real house, so reviewing it needs its own scope and approval, and would test a copy with
  its tools stubbed, never the live agent.
- **Software vulnerabilities by version** (CVE matching) are left to a real vulnerability
  scanner.
- **Physical access, phones' own security, and the internet provider's equipment** in front
  of the firewall.
