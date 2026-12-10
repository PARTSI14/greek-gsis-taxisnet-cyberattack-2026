# IR playbook: compromise of a shared national identity platform

Scope: a single sign-on / identity service (like Taxisnet) used by many public services, hosted on shared
infrastructure (like GSIS), with signs of server-side intrusion **and** large-scale credential attacks.

## Roles

| Role | Owner |
|---|---|
| Incident commander | Platform operator CISO |
| Technical lead (servers, Java middleware) | Infrastructure / middleware team + vendor (e.g. Oracle) |
| Identity lead (logins, accounts, resets) | Identity platform team |
| Liaison | National CSIRT / cybersecurity authority, intelligence service, data protection authority |
| Communications | One spokesperson; one message for citizens |

## First hour

1. Open the incident; start a timeline (UTC). Preserve: memory and disk of suspect middleware hosts,
   WAF and app logs, firewall flows. Increase log retention.
2. Apply the Java4Shell workaround to every unpatched JVM (`-XX:-UseBASE64Intrinsics`), starting with
   internet-facing login and SSO services. Verify with `jcmd`.
3. Turn on bot protection / challenge for the login path; add per-account and per-fingerprint rate limits.
4. Notify the national CSIRT (NIS2 early warning within 24 h).

## First day

1. Hunt with [`../hunting/hunting-checklist.md`](../hunting/hunting-checklist.md), phases 1–4.
2. Isolate hosts with Java child processes, crashes or archiving activity. Do not reboot before memory capture.
3. Run KQL-02 continuously; reset and revoke sessions for every account that succeeded from a noisy source.
4. Decide on forced password reset scope: everyone, or accounts seen in attack traffic first.
5. Prepare citizen message (see below) and publish it before the phishers do.

## Communication rules

- Say what is known, what is not known, and when the next update comes.
- **Do not label incident work as routine upgrades.** If a service goes down for security reasons, say so.
- One rule for citizens, repeated everywhere: *we never send links; change your password only by typing the
  official address yourself.*
- Give an offline route (phone, citizen service centre) for people without internet or digital skills.

## Recovery criteria

- [ ] No exposed JVMs; patch level verified on every host and appliance.
- [ ] No Java child-process, crash or exfiltration alerts for 14 days.
- [ ] Credential-attack traffic blocked or challenged at the edge; success rate from noisy sources ~0.
- [ ] Forced reset completed; MFA available for every service that uses the platform.
- [ ] Post-incident review published (lessons learned, not blame).
