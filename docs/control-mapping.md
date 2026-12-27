# Control mapping

Every finding the harness can report, mapped to the closest **CIS Controls v8** safeguard and
**NIST Cybersecurity Framework 2.0** subcategory. Mappings marked **(check)** are best guesses
that need confirming against the official documents. All of them were written from memory of
the frameworks, not copied from them, so treat the whole table as a draft until checked.

A home network isn't an enterprise. The point is to show which control each check gives
evidence for, not to claim compliance with either framework.

## Hosts

| Finding | What it means | CIS v8 | NIST CSF 2.0 |
|---|---|---|---|
| `<host>/host-firewall-off` | No host firewall is active | 4.4 Implement and manage a firewall on servers | PR.IR-01 Networks protected from unauthorized access |
| `<host>/open-services` | Services listen on every interface (a setting) | 4.8 Uninstall or disable unnecessary services | PR.PS-01 Configuration management applied |
| `<host>/answers-at-home` | Services that answer anyone on the home network (a connection test) | 4.8; 12.2 Secure network architecture **(check)** | PR.IR-01 |
| `<host>/tailnet-only` | Services that answer only over the tailnet (good news) | 12.2 **(check)** | PR.IR-01 |
| `<host>/ssh-passwords` | SSH accepts passwords | 6.5 Require MFA for administrative access **(check)** | PR.AA-03 Users, services and hardware authenticated |
| `<host>/ssh-root` | Root may log in over SSH | 5.4 Restrict administrator privileges to dedicated accounts | PR.AA-05 Access permissions managed, least privilege |
| `<host>/ssh-post-quantum` | Whether SSH prefers post-quantum key exchange | 3.10 Encrypt sensitive data in transit | PR.DS-02 Data in transit protected |
| `<host>/updates` | Updates waiting, and how many are security fixes | 7.3 OS patch management; 7.4 application patch management | PR.PS-02 Software maintained, replaced and removed |
| `<host>/old-package-list` | The package list is stale, so waiting updates are undercounted | 7.3 **(check)** | ID.RA-01 Vulnerabilities identified **(check)** |
| `<host>/failed-services` | Services that failed | none close **(check)** | DE.CM-09 Computing hardware and software monitored **(check)** |
| `<host>/docker-group`, `<host>/lxd-group` | Members of these groups can become root without a password | 5.4; 6.8 Role-based access control **(check)** | PR.AA-05 |
| `<host>/lynis-<code>` | A warning from Lynis's hardening audit | 4.1 Secure configuration process | PR.PS-01 |
| `<host>/collector-changed` | The collector on a host isn't the reviewed version | 2.5 Allowlist authorized software **(check)** | PR.PS-01; DE.CM-09 **(check)** |

## Firewall and cameras

| Finding | What it means | CIS v8 | NIST CSF 2.0 |
|---|---|---|---|
| `cameras/no-block` | No loaded rule blocks cameras from the rest of the network | 13.4 Traffic filtering between network segments | PR.IR-01 |
| `cameras/allowed-out` | A rule lets cameras reach other networks or the internet | 13.4 | PR.IR-01 |
| `cameras/log-outside` | The log shows cameras reaching addresses they shouldn't | 13.4; 13.6 Collect network traffic flow logs **(check)** | DE.CM-01 Networks monitored |
| `cameras/reach-firewall` | Cameras may connect to services on the firewall itself | 13.4; 12.2 **(check)** | PR.IR-01 |
| `cameras/block-not-logged` | The block rule doesn't log | 8.2 Collect audit logs; 13.6 **(check)** | DE.CM-01 |
| `cameras/blocked`, `cameras/log-blocked` | Good news: cameras were blocked | 13.4 | DE.CM-01 |

## Devices and the tailnet

| Finding | What it means | CIS v8 | NIST CSF 2.0 |
|---|---|---|---|
| `devices/unnamed-<mac>` | A device the owner hasn't named, with clues | 1.1 Detailed asset inventory; 1.2 Address unauthorized assets | ID.AM-01 Hardware inventories maintained |
| `odd-name/<hash>` | A device name that looks like a trick (control characters, instructions) | 1.2 **(check)** | DE.CM-01; DE.AE-02 Adverse events analyzed **(check)** |
| `tailnet/stale-<id>` | A tailnet device offline for weeks that can still join | 1.2; 5.3 Disable dormant accounts **(check)** | ID.AM-01; PR.AA-01 Identities and credentials managed **(check)** |

## Network scan

| Finding | What it means | CIS v8 | NIST CSF 2.0 |
|---|---|---|---|
| `scan/<address>-<port>` | A device offers telnet or unencrypted FTP | 3.10; 4.8 | PR.DS-02 |

## Process, not findings

| Feature | CIS v8 | NIST CSF 2.0 |
|---|---|---|
| Risk register (accepted findings, reason, review date) | 7.2 Remediation process **(check)** | ID.RA-06 Risk responses chosen and tracked **(check)**; GV.RM Risk management strategy |
| Run-to-run comparison and "could not recheck" | 7.5/7.6 Vulnerability scans **(check)** | ID.IM-02 Improvements from evaluations **(check)** |
| Outside-in scan of the internet address | 12.2 **(check)** | ID.RA-01 |
