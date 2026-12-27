# Sample report

What a run looks like, without running anything. Two synthetic runs a week apart, made from
documentation addresses only: `findings.json` is the real output of `findings.py` on them
(regenerate it with `make_sample.py`). Below is the plain-English report a person, or a
language model following the rules in the main README, would write from it.

---

**Nothing urgent. One thing fixed, one new device to identify, and the media server and SSH
answer anyone at home.**

**What changed since last week**
- **Fixed:** the nightly backup service had failed last week; this week the failed-services
  check ran and found nothing.
- **New device:** `192.0.2.40` joined the network. Its clues: a network chip by "Example
  Chips", it checks in with a cloud service on port 8883, and it broadcasts on port 2021,
  which Bambu Lab printers use for discovery. *Best guess: a 3D printer.* Who is it? Name it in
  the inventory and it stops being a question.

**What needs attention**
1. **Two services answer anyone on the home network:** SSH (port 22) and the media server
   (port 8096). This comes from connection tests, so it's what actually answers, not just a
   setting. If guests or smart devices share the network, either could be reached from them.
   The admin panel (port 9090) answers only over the tailnet, which is good.
2. **Two updates are waiting, one of them a security fix (openssl).** Install them.
3. **`old-laptop` hasn't been online for 69 days but could still join the tailnet** with its
   owner's full access. Remove it in the Tailscale admin console if it's gone for good.
4. **Low:** the server has no host firewall, so the network is its only filter.

**Accepted:** SSH accepts passwords, accepted by the owner until 2026-07-15 (emergency access
from a phone; failed logins raise an alert).

**Good news:** the firewall's rules block the cameras from everything they shouldn't reach.

**What this run can't tell you:** it was a quick run, so devices weren't port-scanned, and
nothing was reported as not collected or not analysed.
