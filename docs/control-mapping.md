# Control mapping

Every finding the harness can report, mapped to the closest **CIS Controls v8.1** safeguard
and **NIST Cybersecurity Framework 2.0** subcategory. Checked on 2026-12-27 against the CIS
Controls Navigator (v8.1) and NIST's CSF 2.0 reference spreadsheet. Safeguard and subcategory
names are shortened here; the official documents have the full wording. Mappings marked
**(partial)** cover only part of what the control asks, and "none" means no control fits well.

A home network isn't an enterprise. The point is to show which control each check gives
evidence for, not to claim compliance with either framework.

## Hosts

| Finding | What it means | CIS v8.1 | NIST CSF 2.0 |
|---|---|---|---|
| `<host>/host-firewall-off` | No host firewall is active | 4.4 Implement and manage a firewall on servers | PR.IR-01 Networks protected from unauthorized access |
| `<host>/open-services` | Services listen on every interface (a setting) | 4.8 Uninstall or disable unnecessary services | PR.PS-01 Configuration management applied |
| `<host>/answers-at-home` | Services that answer anyone on the home network (a connection test) | 4.4 Implement and manage a firewall on servers; 4.8 | PR.IR-01 |
| `<host>/tailnet-only` | Services that answer only over the tailnet (good news) | 12.2 Establish and maintain a secure network architecture | PR.IR-01 |
| `<host>/ssh-passwords` | SSH accepts passwords | 6.5 Require MFA for administrative access (closest fit: SSH keys alone aren't MFA either) | PR.AA-03 Users, services and hardware authenticated |
| `<host>/ssh-root` | Root may log in over SSH | 5.4 Restrict administrator privileges to dedicated accounts | PR.AA-05 Access permissions managed, least privilege |
| `<host>/ssh-post-quantum` | Whether SSH prefers post-quantum key exchange | 3.10 Encrypt sensitive data in transit | PR.DS-02 Data in transit protected |
| `<host>/updates` | Updates waiting, and how many are security fixes | 7.3 OS patch management; 7.4 application patch management | PR.PS-02 Software maintained, replaced and removed |
| `<host>/old-package-list` | The package list is stale, so waiting updates are undercounted | 7.3 | ID.RA-01 Vulnerabilities identified, validated and recorded |
| `<host>/failed-services` | Services that failed | none: no safeguard covers service health | DE.CM-09 Computing hardware and software monitored |
| `<host>/docker-group`, `<host>/lxd-group` | Members of these groups can become root without a password | 5.4 | PR.AA-05 |
| `<host>/lynis-<code>` | A warning from Lynis's hardening audit | 4.1 Secure configuration process | PR.PS-01 |
| `<host>/collector-changed` | The collector on a host isn't the reviewed version | 2.7 Allowlist authorized scripts **(partial: detects a change, doesn't block it)** | ID.RA-09 Integrity of software assessed before use; DE.CM-09 |

## Firewall and cameras

| Finding | What it means | CIS v8.1 | NIST CSF 2.0 |
|---|---|---|---|
| `cameras/no-block` | No loaded rule blocks cameras from the rest of the network | 13.4 Traffic filtering between network segments | PR.IR-01 |
| `cameras/allowed-out` | A rule lets cameras reach other networks or the internet | 13.4 | PR.IR-01 |
| `cameras/log-outside` | The log shows cameras reaching addresses they shouldn't | 13.4; 8.11 Conduct audit log reviews | DE.CM-01 Networks monitored |
| `cameras/reach-firewall` | Cameras may connect to services on the firewall itself | 13.4; 12.2 | PR.IR-01 |
| `cameras/block-not-logged` | The block rule doesn't log | 8.2 Collect audit logs | PR.PS-04 Log records generated for continuous monitoring |
| `cameras/blocked`, `cameras/log-blocked` | Good news: cameras were blocked | 13.4 | DE.CM-01 |

## Devices and the tailnet

| Finding | What it means | CIS v8.1 | NIST CSF 2.0 |
|---|---|---|---|
| `devices/unnamed-<mac>` | A device the owner hasn't named, with clues | 1.1 Detailed asset inventory; 1.2 Address unauthorized assets | ID.AM-01 Hardware inventories maintained |
| `odd-name/<hash>` | A device name that looks like a trick (control characters, instructions) | none close: no safeguard covers hostile input | DE.CM-01; DE.AE-02 Potentially adverse events analyzed |
| `tailnet/stale-<id>` | A tailnet device offline for weeks that can still join | 5.3 Disable dormant accounts **(partial: a device key treated as an account)** | PR.AA-01 Identities and credentials for users, services and hardware managed; ID.AM-01 |

## Network scan

| Finding | What it means | CIS v8.1 | NIST CSF 2.0 |
|---|---|---|---|
| `scan/<address>-<port>` | A device offers telnet or unencrypted FTP | 3.10; 4.6 Securely manage enterprise assets (avoid telnet); 4.8 | PR.DS-02 |

## Process, not findings

| Feature | CIS v8.1 | NIST CSF 2.0 |
|---|---|---|
| Risk register (accepted findings, reason, review date) | 7.2 Establish and maintain a remediation process | ID.RA-06 Risk responses chosen, planned and tracked; ID.RA-07 Exceptions recorded and tracked |
| Run-to-run comparison and "could not recheck" | 7.5 Vulnerability scans of internal assets (authenticated and unauthenticated) | ID.IM-01 Improvements identified from evaluations |
| Outside-in scan of the internet address | 7.6 Vulnerability scans of externally-exposed assets **(partial: run by hand, not automated monthly)** | ID.RA-01 |
