# Greek GSIS / Taxisnet / myAADE cyberattack (Dec 2026): analysis, hunting and detections

Incident analysis and detection engineering for the **December 2026 cyberattack on the Greek General Secretariat
for Information Systems and Digital Governance (ΓΓΠΣΔΔ / GSIS)**, the shared state infrastructure behind
**Taxisnet** authentication, the **myAADE** tax portal of the Independent Authority for Public Revenue (ΑΑΔΕ)
and hundreds of other public-sector applications.

<p align="center">
  <img src="assets/gsis-taxisnet-timeline.png" width="720" alt="Timeline of the GSIS / Taxisnet cyberattack, late Nov to 12 Dec 2026">
</p>

> **The target was not one agency. It was the plumbing.** One identity platform (Taxisnet) and one shared
> infrastructure (GSIS) serve tax, social insurance, benefits and gov.gr. Compromise or lose trust in that
> layer and every service on top of it is exposed at once.

---

## What is known (as of 10 Dec 2026)

| | Status | Source |
|---|---|---|
| Attack on GSIS infrastructure, confirmed by the Ministry of Digital Governance on Fri 4 Dec | **Confirmed** | Ministry; The Record; Security Affairs |
| Officials say the activity was first noticed in the **early part of the week before** (≈30 Nov–1 Dec); other sources say the intrusion ran ~72 h before discovery | Official (10 Dec press conference) / anonymous sources | Ta Nea, Cretalive; Proto Thema |
| **myAADE offline Sat 5 Dec, 12:45–15:30.** Officially an "upgrade of GSIS infrastructure" | Confirmed outage; link to attack disputed | To Vima; The Record |
| Sun 6 Dec: Secretary-General D. Anagnostopoulos says the attack is **ongoing**; citizens told to change Taxisnet passwords | Official | ERT via The Record; Proto Thema |
| Usernames and passwords for tax accounts obtained; traces of **file-extraction tools**; **AI agents** used | **Anonymous sources only** | Proto Thema (5 Dec) |
| National Intelligence Service (ΕΥΠ) joined the investigation | Reported | Proto Thema |
| ~**20,000 access attempts in 10 minutes from ~1,300 computers**, behind VPNs; **700+ servers** traced | Reported from 10 Dec press conference | To Pontiki |
| Weak points: **software vulnerabilities in Java** and information systems; investigation with **Oracle** | Official (10 Dec) | Kastoriani Estia / dnews liveblog; Cretalive |
| **No leak of citizens' personal data identified**; no ransomware found | Official (Minister D. Papastergiou) | To Pontiki; liveblog |
| Attacks from European IP addresses still continuing on 10 Dec | Official | Liveblog |
| Perpetrator | **Not identified.** North Korea speculation dismissed for lack of evidence; Chinese suspicion relates to the separate MFA / Justice incident | To Vima; Security Affairs; The Record |
| Phishing / smishing wave impersonating ΑΑΔΕ, using the attack as a lure | **Confirmed** | ΑΑΔΕ press release, 7 Dec |

**Is it Java4Shell?** Officials named Java vulnerabilities and Oracle, and Greek media point to
**CVE-2026-114938 ("Java4Shell")**, patched by Oracle on 17 Nov 2026. The Secretary-General **did not confirm**
it was the entry point. This pack covers Java4Shell exposure and exploitation behaviour, but treats it as a
hypothesis.

**Not part of this incident:** the my1521 call-centre data leak at contractor Choose (ransomware) and the
November attack on the Ministries of Foreign Affairs and Justice (see
[hellenic-mfa-vapor-panda-detections](https://github.com/PARTSI14/hellenic-mfa-vapor-panda-detections)).

## Working model of the attack

Public reporting describes three strands. This repo builds detections for each.

```
A. INFRASTRUCTURE                    B. IDENTITY                         C. CITIZENS
Java / Oracle middleware vuln   →    Distributed credential attack   →   Phishing / smishing
on shared GSIS servers               on Taxisnet login                   "change your Taxisnet password"
(Java4Shell suspected, T1190)        20k attempts / 10 min, 1,300 hosts  fake ΑΑΔΕ links (T1566)
  └ file-extraction tooling            VPN-masked sources (T1110.004)     └ credential harvest feeds B
    (T1560, T1041)                     └ any success = account takeover
```

## Repository contents

| Path | What it is |
|---|---|
| [`report/incident-analysis.md`](report/incident-analysis.md) | Incident analysis in NIST SP 800-61 order: summary, timeline, findings, ATT&CK, impact, containment → lessons learned |
| [`hunting/hunting-checklist.md`](hunting/hunting-checklist.md) | Hunts by phase: Java exposure, exploitation, staging, credential attacks, phishing |
| [`detections/kql/`](detections/kql/) | 10 Microsoft Sentinel / Defender XDR queries |
| [`detections/sigma/`](detections/sigma/) | 6 Sigma rules + 2 Sigma v2 correlations (converted to KQL and SPL in CI) |
| [`scripts/java4shell_exposure_check.sh`](scripts/java4shell_exposure_check.sh) | Read-only Linux check: CPU flags, running JVM versions, workaround flags, `hs_err_pid` crash files |
| [`scripts/stuffing_detector.py`](scripts/stuffing_detector.py) | Finds distributed credential-stuffing bursts in web access logs (stdlib only) |
| [`scripts/convert_sigma.py`](scripts/convert_sigma.py) | Validates Sigma rules; converts to KQL (Defender XDR) and SPL |
| [`playbooks/IR_national_identity_platform.md`](playbooks/IR_national_identity_platform.md) | IR playbook for a shared citizen identity platform |
| [`iocs/`](iocs/) | Observables. **No technical IOCs have been published**; the file says so instead of inventing them |
| [`mitre/attack-layer.json`](mitre/attack-layer.json) | ATT&CK Navigator layer, scored by coverage |
| [`tests/`](tests/) | Tests for both scripts |

## Detections

| ID | Name | ATT&CK |
|---|---|---|
| KQL-01 | Distributed credential stuffing: many sources, many accounts, short window | T1110.004 |
| KQL-02 | Stuffing success: account logs in from a source that failed on many accounts | T1110.004, T1078 |
| KQL-03 | One account, many countries / ASNs in a short window (VPN-hopping takeover) | T1078, T1090.003 |
| KQL-04 | Java service spawns a shell or recon tool | T1190, T1059.004 |
| KQL-05 | JVM crash files (`hs_err_pid*.log`) on servers: possible memory-corruption exploit attempts | T1190 |
| KQL-06 | Java4Shell exposure inventory: JVMs running without the workaround flag | — (exposure) |
| KQL-07 | Archiving / file-extraction tools run by service accounts on servers | T1560.001, T1005 |
| KQL-08 | Large outbound transfer from server segments | T1041, T1048 |
| KQL-09 | Machine-speed command bursts on servers (AI-agent tempo) | T1059 |
| KQL-10 | Phishing that rides the incident: Taxisnet / ΑΑΔΕ lures from non-government domains | T1566.002 |
| SIG-01 | Java runtime spawns Linux shell | T1190, T1059.004 |
| SIG-02 | JVM crash file created | T1190 |
| SIG-03 | Archive tool run by a Java / app service account | T1560.001 |
| SIG-04 | Upload tool (rclone, curl -T/-F, scp) from a Java service context | T1048, T1567 |
| SIG-05 | Failed web login (base rule for correlations) | T1110 |
| SIG-06 | Successful web login (base rule) | T1078 |
| CORR-01 | Many distinct accounts failing from one source | T1110.004 |
| CORR-02 | One account failing from many sources | T1110.004 |

Thresholds are starting points. The Taxisnet front end is not public, so the web-login queries assume a WAF or
reverse proxy that logs the login path, status and username; adapt field names to your stack.

## Quick start

```bash
# Is this host exposed to Java4Shell? (read-only)
sudo ./scripts/java4shell_exposure_check.sh

# Credential-stuffing bursts in an access log
python3 scripts/stuffing_detector.py /var/log/nginx/access.log --login-path /login --window 600

# Tests and Sigma conversion
pip install pytest pysigma-backend-kusto pysigma-backend-splunk
pytest -q tests
python scripts/convert_sigma.py
```

## Top 5 actions for any organisation running a shared citizen-facing platform

1. **Patch Java now.** Fixed builds 17.0.21.1 / 21.0.13.1 / 25.0.5.1 / 27.0.1.1, or run with
   `-XX:-UseBASE64Intrinsics` until you can. Do not trust a vendor appliance until it confirms.
2. **Phishing-resistant MFA on the identity platform**, not only on high-value services. Passwords that
   expire every six months do not stop stuffing; a second factor does.
3. **Rate-limit and fingerprint the login**, per account and per source, and alert on distributed patterns.
   1,300 hosts × 15 attempts each looks quiet per IP.
4. **Never schedule recovery work as "upgrades".** Unexplained outages during an incident damage trust and
   hand phishers a story.
5. **Tell citizens the one rule:** the authority never sends a link. Repeat it on every channel.

## Sources

- The Record: *Greece takes tax portal offline amid investigation into cyberattack* (Dec 2026): https://therecord.media/greece-tax-portal-myaade-disruption
- Proto Thema EN: *Hackers may still be inside Greek government systems after stealing tax login details* (5 Dec 2026): https://en.protothema.gr/2026/12/05/hackers-may-still-be-inside-greek-government-systems-after-stealing-tax-login-details/
- To Vima: *Cyberattack on Greek public sector: extent of damage unknown* (Dec 2026): https://tovima.com/society/cyberattack-on-greek-public-sector-extent-of-damage-unknown
- Security Affairs: *Greece takes tax portal offline after cyberattack on government systems* (6 Dec 2026): https://securityaffairs.com/204752/intelligence/greece-takes-tax-portal-offline-after-cyberattack-on-government-systems.html
- ΑΑΔΕ press release, 7 Dec 2026 (phishing warning): https://www.aade.gr/sites/default/files/2026-12/dt_07.12.2026._.pdf
- To Pontiki: press conference report, 10 Dec 2026: https://topontiki.gr/2026/12/10/kivernoepithesi-sti-ng-pliroforiakon-sistimaton-20-000-apopires-isvolis-se-10-lepta-giati-prepi-na-allachtoun-i-kodiki-taxisnet-eos-ton-martio
- Ta Nea: press conference, 10 Dec 2026: https://www.tanea.gr/2026/12/10/politics/live-i-synenteyksi-typou-gia-tin-kyvernoepithesi-sti-ggps/
- Kastoriani Estia liveblog (from dnews), 10 Dec 2026: https://kastorianiestia.gr/kyvernoepitheseis-sti-ngps-ypochreotiki-allagi-kodikon-taxisnet-anakoinose-i-kyvernisi-liveblog/
- Cretalive liveblog, 10 Dec 2026: https://www.cretalive.gr/ellada/live-oi-anakoinoseis-gia-tis-kybernoepitheseis-ypohreotiki-allagi-kodikon-sto-taxisnet-apo
- Stingrai: *Java4Shell (CVE-2026-114938): what is confirmed* (19 Nov 2026): https://www.stingrai.io/blog/java4shell-java-rce-oracle-november-2026
- CSA Singapore alert AL-2026-166 (Java4Shell): https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2026-166/

## Disclaimer

Built from public reporting only; much of the detail comes from anonymous sources and may change.
Attribution is the job of national authorities. Detections need tuning before production use.

---
Detection engineering by **Stelios Partsinevelos** · [github.com/PARTSI14](https://github.com/PARTSI14)

## License

MIT
