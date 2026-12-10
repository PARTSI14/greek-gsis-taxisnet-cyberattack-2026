# Incident analysis: cyberattack on GSIS / Taxisnet / myAADE (Greece, December 2026)

Written in the structure of an incident report (NIST SP 800-61 order), from public information only. This is an
analyst's reconstruction for training and detection engineering, not the government's report. Many details come
from anonymous sources quoted in Greek media and are marked as such.

## 1. Document control

| Field | Value |
| --- | --- |
| Incident | Intrusion into shared state IT infrastructure of the General Secretariat for Information Systems and Digital Governance (ΓΓΠΣΔΔ / GSIS) |
| Services in scope | Taxisnet authentication, myAADE (ΑΑΔΕ), GSIS Interoperability Centre, gov.gr services that log in with Taxisnet |
| Analyst | Stelios Partsinevelos |
| Report date | 2026-12-10 |
| Intrusion start | Not disclosed. Officials: noticed early in the week of 30 Nov; anonymous sources: ~72 h before Fri 4 Dec |
| Severity | Critical (national identity platform; possible credential exposure for millions of users) |
| Status | Officials say malicious activity was removed; external attack attempts continue; forensics ongoing |

## 2. Executive summary

**What happened.** Attackers targeted the GSIS infrastructure that hosts Taxisnet, the login system used by
more than 9 million taxpayers and businesses for tax, social insurance, benefits and gov.gr. The Ministry of
Digital Governance confirmed the attack on Friday 4 December 2026. The myAADE tax portal went offline for almost
three hours the next day. Officials named software vulnerabilities in Java and are investigating with Oracle.

**How it was done (as reported).** At the 10 December press conference, officials described about 20,000 access
attempts in 10 minutes from roughly 1,300 computers hidden behind VPNs, and more than 700 servers that had to be
traced. Anonymous sources told Proto Thema that the intruders obtained tax-account usernames and passwords, left
traces of file-extraction tools and used AI agents. Officials have not confirmed credential theft.

**Impact.** Officially, no leak of citizens' personal data has been identified and no ransomware was found. The
government nevertheless ordered a **mandatory change of all Taxisnet passwords**, phased from January 2027 and
completed before the tax-filing season, with six-month expiry afterwards, and is extending one-time-password 2FA.
A phishing and smishing wave impersonating ΑΑΔΕ started within days.

**Top recommendations.**
1. Patch every Java runtime on internet-facing and shared servers (Java4Shell fixed builds), including vendor appliances.
2. Put phishing-resistant MFA in front of the national identity platform, not only individual services.
3. Detect distributed credential attacks across sources and accounts, not per IP.

## 3. Detection: initial alert

| Field | Value |
| --- | --- |
| Alert source | Not disclosed. GSIS staff detected the activity (Proto Thema: Friday morning; officials: earlier that week) |
| First indications | Not public. Officials later cite a burst of ~20,000 access attempts in 10 minutes |
| Triage verdict | True positive. Confirmed by the Ministry on 4 Dec |

**Why escalated.** Activity on the infrastructure that authenticates the whole population, with signs of data
extraction tooling, is a national-level incident. ΕΥΠ (National Intelligence Service), the National
Cybersecurity Authority (ΕΑΚ), the General Secretariat for the Protection of Critical Entities and the Ministry
of Finance joined the response.

## 4. Analysis: scope and data sources

**Scope.** GSIS shared hosting and middleware (Java / Oracle stack), Taxisnet authentication front ends, myAADE,
the Pothen Esches asset-declaration platform (taken offline as a precaution, officially for unrelated
security work), and any other public body hosted on GSIS infrastructure.

| Source | What it shows |
| --- | --- |
| WAF / reverse proxy logs on Taxisnet login | Credential attacks: sources, usernames, success/failure, timing |
| Application server logs (Java middleware) | Malformed requests, decoding errors, crashes (`hs_err_pid`), unexpected child processes |
| Endpoint telemetry on Linux/Windows servers | Process trees under Java services, archiving tools, new files |
| Network flow / firewall | Outbound volume from server segments, VPN exit nodes, internal lateral connections |
| Identity platform audit | Password changes, recovery flows, sessions per account |
| Mail and SMS gateway / abuse reports | Phishing lures impersonating ΑΑΔΕ |

Officials said the investigation required analysing about one million log files across more than 700 servers.

## 5. Analysis: incident timeline

| Date (2026) | Event | Source |
| --- | --- | --- |
| 17 Nov | Oracle and OpenJDK release fixes for Java4Shell (CVE-2026-114938); CISA urges immediate patching | Oracle; CISA; To Vima |
| 18 Nov | CERT-EU and Greece's ΕΑΚ issue warnings about the Java flaw | To Vima |
| 30 Nov–1 Dec | Separate attack on Ministries of Foreign Affairs and Justice; ΕΑΚ says it is contained on 1 Dec | Reuters; To Vima |
| Early week of 30 Nov | Officials say the GSIS activity was first noticed | 10 Dec press conference |
| ~1–3 Dec | Anonymous sources: intrusion running ~72 h before discovery | Proto Thema |
| Fri 4 Dec | Ministry of Digital Governance confirms the attack; working with ΕΑΚ and others | The Record; Security Affairs |
| Sat 5 Dec 12:45–15:30 | myAADE offline; officially an "upgrade of GSIS infrastructure" | To Vima |
| 5 Dec | Proto Thema: tax-account credentials obtained, file-extraction tool traces, AI agents, ΕΥΠ joins | Proto Thema |
| Sun 6 Dec | Anagnostopoulos on ERT: attack ongoing, not resolved operationally; change Taxisnet passwords | The Record; To Vima |
| Mon 7 Dec | ΑΑΔΕ warns of phishing / smishing using the attack as a pretext | ΑΑΔΕ press release |
| Thu 10 Dec | Press conference: no personal-data leak found; Java vulnerabilities; Oracle investigating; European IPs; mandatory password change; OTP 2FA from the new year | Ta Nea; To Pontiki; liveblogs |
| Sat 12 Dec 06:30–09:30 | Planned upgrade: Taxisnet authentication, Interoperability Centre, TAXISnet, ICISnet unavailable | To Pontiki |

## 6. Analysis: technical findings

### F-01: Software vulnerability in the Java / Oracle stack
Officials described the weak points as vulnerabilities in Java and information systems and said Oracle, the
vendor, is part of the investigation. Java4Shell (CVE-2026-114938) is the obvious candidate: a heap overflow in
OpenJDK's AVX-512 Base64 decoder, reachable before authentication through Base64 input such as HTTP Basic
credentials, SAML artefacts, tokens and cookies, and patched only 2–3 weeks before the attack. **Not confirmed.**
Identity and SSO front ends are exactly the kind of application that decodes Base64 before login.

### F-02: Distributed, high-volume access attempts
About 20,000 attempts in 10 minutes from roughly 1,300 computers works out to ~15 attempts per host, below most
per-IP rate limits. VPN exit nodes in European countries hid the real origin. This is the signature of
distributed credential stuffing or password spraying against a login, and it continued on 10 Dec.

### F-03: Possible credential theft
Anonymous sources say usernames and passwords for tax accounts were obtained; officials say no personal-data
leak has been identified but still ordered every Taxisnet password to be changed. Many citizens still use the
initial password issued with their κλειδάριθμος, which raises the value of any stolen or reused credential.

### F-04: Data-staging tooling
Anonymous sources report traces of file-extraction tools and an ongoing forensic examination of what was copied.
Volume and content are unknown.

### F-05: AI-assisted tempo
Anonymous sources say AI agents were used; officials said AI increased the speed and complexity of the attacks.
The November MFA intrusion and other December 2026 cases (ARTEX, CyberStrikeAI) show the same pattern of
overlapping phases within minutes.

### F-06: Opportunistic phishing
Within three days, criminals sent SMS and e-mail impersonating ΑΑΔΕ asking citizens to "change their Taxisnet
password" via a link. Any credentials harvested this way feed back into F-02.

### F-07: Crisis communication gaps
Outages were described as scheduled upgrades while the attack was public, and the Pothen Esches suspension was
denied as related. Officials later said weekend "upgrades" would stop and systems would be taken down
immediately when a vulnerability is found.

## 7. Analysis: MITRE ATT&CK mapping

| Tactic | Techniques | Basis |
| --- | --- | --- |
| Reconnaissance | T1595.002 Vulnerability Scanning | Inferred |
| Resource Development | T1586 Compromise Accounts (phishing harvest) | Reported (phishing) |
| Initial Access | T1190 Exploit Public-Facing Application; T1078 Valid Accounts; T1566.002 Spearphishing Link (citizens) | Officials (Java); anonymous (credentials); ΑΑΔΕ |
| Execution | T1059 Command and Scripting Interpreter | Inferred |
| Credential Access | T1110.004 Credential Stuffing; T1110.003 Password Spraying | Officials (volume) |
| Discovery | T1046 Network Service Discovery | Inferred (700+ servers) |
| Collection | T1005 Data from Local System; T1560.001 Archive via Utility | Anonymous (extraction tools) |
| Command and Control | T1090.003 Multi-hop Proxy (VPN) | Officials |
| Exfiltration | T1041 Exfiltration Over C2 Channel; T1048 Alternative Protocol | Inferred |

## 8. Analysis: indicators of compromise

No IP addresses, domains, hashes or tool names have been published. See [`../iocs/README.md`](../iocs/README.md).
The only published technical anchor is the suspected vulnerability, CVE-2026-114938.

## 9. Analysis: impact assessment

| Asset | Impact |
| --- | --- |
| Taxisnet credentials (9M+ users) | Possibly exposed (anonymous sources); all to be reset |
| myAADE | ~3 h outage on 5 Dec; further planned outage 12 Dec |
| Pothen Esches (≈150,000 filers/year, highly sensitive financial data) | Suspended; OTP 2FA being added; access to data unknown |
| Other bodies hosted on GSIS | Being checked; unknown |
| Public trust | Damaged by unclear communication and phishing wave |

**Regulatory.** GDPR breach assessment (72 h) applies if personal data is confirmed accessed. Under NIS2 (Greek
law 5160/2024), GSIS as a public-administration entity owes an early warning within 24 h and an incident
notification within 72 h to the competent CSIRT.

## 10. Containment

1. Block or challenge the distributed login traffic: per-account and per-fingerprint rate limits, CAPTCHA or
   step-up on anomalous logins, temporary geo or ASN restrictions for known VPN ranges.
2. Isolate Java middleware hosts that show crashes, unexpected child processes or archiving activity.
3. Apply the Java4Shell workaround (`-XX:-UseBASE64Intrinsics`) on every unpatched JVM immediately.
4. Invalidate sessions and tokens issued during the intrusion window.
5. Take down phishing domains; push the "we never send links" message on all channels.

## 11. Eradication

1. Patch all JVMs to fixed builds; inventory vendor appliances that bundle Java and confirm their status.
2. Hunt every server reached (700+) for web shells, new services, scheduled tasks, new accounts and keys.
3. Remove extraction tooling and confirm what was staged from file timestamps and flow data.
4. Rebuild hosts where integrity can't be shown.

## 12. Recovery

1. Force password reset for all Taxisnet accounts (planned Jan–Mar 2027), only through the official portal.
2. Roll out OTP / gov.gr Wallet 2FA across services that authenticate with Taxisnet.
3. Monitor for 90 days with the detections in this repository; credential stuffing using stolen pairs may come later.
4. Provide an offline path for citizens without internet access (raised at the press conference, unanswered).

## 13. Lessons learned and recommendations

**Root cause (provisional).** A software vulnerability in shared Java infrastructure, a single password-only
identity layer for the whole state, and passwords that many users never changed.

**Detection gaps.** Per-IP thresholds miss 1,300 hosts making 15 attempts each. Patch windows of weeks are too
long when a pre-auth bug is public and AI tooling turns disclosures into exploits in days.

**Recommendations.**
1. Treat the identity platform as critical infrastructure: dedicated WAF, bot management and MFA by default.
2. Patch critical pre-auth flaws within days, with an emergency process that does not wait for weekends.
3. Segment shared hosting so one tenant's compromise does not reach others.
4. Monitor Java services for child processes, crashes and archiving. These are cheap, high-signal detections.
5. Communicate plainly during incidents: say what is known, what is not, and the one rule citizens need.
6. Replace expiring passwords as the main control with phishing-resistant authentication. Forced rotation
   alone mostly produces predictable passwords.

## Sources

- [The Record: Greece takes tax portal offline amid investigation into cyberattack](https://therecord.media/greece-tax-portal-myaade-disruption)
- [Proto Thema EN, 5 Dec 2026](https://en.protothema.gr/2026/12/05/hackers-may-still-be-inside-greek-government-systems-after-stealing-tax-login-details/)
- [To Vima: Cyberattack on Greek public sector, extent of damage unknown](https://tovima.com/society/cyberattack-on-greek-public-sector-extent-of-damage-unknown)
- [Security Affairs, 6 Dec 2026](https://securityaffairs.com/204752/intelligence/greece-takes-tax-portal-offline-after-cyberattack-on-government-systems.html)
- [ΑΑΔΕ press release, 7 Dec 2026](https://www.aade.gr/sites/default/files/2026-12/dt_07.12.2026._.pdf)
- [To Pontiki, 10 Dec 2026](https://topontiki.gr/2026/12/10/kivernoepithesi-sti-ng-pliroforiakon-sistimaton-20-000-apopires-isvolis-se-10-lepta-giati-prepi-na-allachtoun-i-kodiki-taxisnet-eos-ton-martio)
- [Ta Nea, 10 Dec 2026](https://www.tanea.gr/2026/12/10/politics/live-i-synenteyksi-typou-gia-tin-kyvernoepithesi-sti-ggps/)
- [Kastoriani Estia liveblog, 10 Dec 2026](https://kastorianiestia.gr/kyvernoepitheseis-sti-ngps-ypochreotiki-allagi-kodikon-taxisnet-anakoinose-i-kyvernisi-liveblog/)
- [Stingrai: Java4Shell, what is confirmed](https://www.stingrai.io/blog/java4shell-java-rce-oracle-november-2026)
