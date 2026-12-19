/**
 * A fictional incident report, written for this demo so the desk opens with
 * something real to read. Every identifier in it is handled by the same code
 * that handles a pasted report. It is not a real incident and the IPs come
 * from the documentation ranges.
 */
export const SAMPLE_REPORT = `Incident report IR-2026-118 — edge VPN compromise, Abu Tig office
Prepared by the on-call analyst, 2026-12-14. Distribution: security team, IT operations.

At 02:41 UTC on 2026-12-14 the perimeter firewall recorded a burst of 4,812 TLS handshakes against the VPN web server on 203.0.113.47 port 443. The appliance is a Cisco Secure Firewall ASA running firmware 9.16.4, and it was still exposed to CVE-2026-131524, the pre-authentication flaw in the VPN web server that the vendor advisory published on 2026-12-11.

At 03:07 UTC an authenticated tunnel was established from 198.51.100.23 using the account svc_backup. That account is a valid account that had not been used since October and was excluded from the MFA rollout.

At 03:19 UTC a PowerShell one-liner ran as svc_backup and fetched a second stage from https://cdn-update-sync.top/stage2.ps1. The payload was base64 encoded and written to disk with certutil. The SHA256 of the dropped file is 9f2c4b1d7a8e5f0c3b6d9a2e4f7c1b8d5a3e6f9c2b4d7a1e8f5c3b6d9a2e4f70.

The portal host is a Windows server running Internet Information Services 10, which is still exposed to CVE-2026-105519, the path-equivalence flaw that lets a crafted URL reach files outside the web root. We found no evidence it was used in this intrusion, but it is the same host.

At 03:31 UTC lsass.exe was opened by an unsigned binary in C:\\ProgramData\\msupd\\, consistent with credential dumping. NTLM material for 11 accounts was recovered from the process memory.

At 03:44 UTC the actor moved laterally with RDP to 10.20.4.18 and then used the admin share on 10.20.4.22. Both hosts accepted svc_backup because it was a local administrator there.

At 04:02 UTC schtasks.exe registered a task named MicrosoftEdgeUpdateTask that ran every 15 minutes from a script in the same ProgramData folder, giving the actor persistence.

At 04:20 UTC the host began sending SMB traffic to 45.133.1.88 port 445; roughly 2.1 GB left the network over 51 minutes.

At 05:11 UTC vssadmin delete shadows /all /quiet ran on FS01, and files across two shares were encrypted with a .crypt extension. A note named README_RESTORE.txt was written to each share.

A separate finding for the intranet: the Drupal site on 10.20.4.9 is running a build exposed to CVE-2026-154269, an incorrect-authorization flaw that allows forceful browsing of unpublished content. It is unrelated to this intrusion and should be patched in the same window.

Containment: the appliance was isolated at 05:40 UTC, svc_backup was disabled, all 11 affected accounts were reset, and FS01 was rebuilt from the 2026-12-13 backup. Gaps found: no EDR coverage on the VPN segment, MFA not enforced for service accounts, and the appliance had not been patched although the advisory was nine days old.`;
