# Hunting checklist: GSIS / Taxisnet attack pattern

Use this on any shared platform that authenticates citizens or customers and runs Java middleware.
Each hunt names the data source, what to look for, and the matching detection in this repo.

## Phase 0: Exposure (do first)

- [ ] **Java4Shell inventory.** Every JVM on 17.0.6+ / 21 / 25 / 27 below the fixed build, on x86-64 with AVX-512 VBMI.
      Run `scripts/java4shell_exposure_check.sh`; in Defender run KQL-06. Include appliances that bundle Java
      (SSO/IdP, API gateways, Atlassian, Jenkins, Keycloak, Kafka, OpenSearch).
- [ ] **Workaround verified, not assumed.** `jcmd <pid> VM.flags -all | grep UseBASE64Intrinsics` must show
      `false` with origin `{command line}`.
- [ ] **Pre-auth Base64 inputs.** List login, SSO and API endpoints that decode Basic auth, SAML, JWT-like
      tokens or remember-me cookies before authentication. These are the attack surface.

## Phase 1: Initial access (T1190)

- [ ] **Java → shell.** Child processes of Java services, especially recon (`id`, `uname`, `whoami`, `curl`). KQL-04, SIG-01.
- [ ] **JVM crashes.** `hs_err_pid*.log` since 17 Nov 2026; crashes in Base64 / `StubRoutines` frames. KQL-05, SIG-02.
- [ ] **Malformed Base64 at the edge.** WAF logs: oversized or malformed `Authorization: Basic`, `SAMLResponse`,
      cookies with invalid padding; spikes of 400/500 on login paths from a few sources.
- [ ] **New files in web-served paths** (`webapps/`, `deployments/`, `public/`) after the patch date: JSP, WAR, class files.

## Phase 2: Discovery and lateral movement

- [ ] **Machine-speed command bursts** under one parent. KQL-09.
- [ ] **East-west scanning** from app servers: one internal host touching many internal hosts/ports in minutes.
      Officials traced 700+ servers; find which ones the intruder touched, not just which ones exist.
- [ ] **New accounts, keys, services, scheduled tasks** on middleware hosts since the intrusion window.
- [ ] **Shared-hosting tenants.** Connections from the compromised segment into other agencies' systems.

## Phase 3: Collection and exfiltration (T1560, T1041, T1048)

- [ ] **Archivers and DB exports** run by service accounts or to temp paths. KQL-07, SIG-03.
- [ ] **Upload tools** (rclone, scp, curl -T/-F) from Java context. SIG-04.
- [ ] **Outbound volume** from server subnets vs 14-day baseline. KQL-08.
- [ ] **Credential stores.** Access to the tables or LDAP branches that hold citizen password hashes, and to
      config files with DB credentials.

## Phase 4: Identity attacks (T1110.004, T1078)

- [ ] **Platform-wide bursts.** Distinct sources × distinct accounts per 10 minutes. KQL-01, `scripts/stuffing_detector.py`.
- [ ] **Successes from noisy sources.** KQL-02. Each hit is a probable account takeover.
- [ ] **Per-source and per-account correlations.** CORR-01, CORR-02.
- [ ] **VPN hopping.** One account from 3+ countries or 4+ ASNs in an hour. KQL-03.
- [ ] **Post-login changes** on taken-over accounts: contact details, IBAN, authorisations to accountants,
      downloads of tax certificates.
- [ ] **Accounts still on initial passwords.** Prioritise them for forced reset; they are the easiest targets.

## Phase 5: Phishing that follows the news (T1566.002)

- [ ] **Lures** mentioning Taxisnet / ΑΑΔΕ / password change, from non-`gov.gr` domains. KQL-10.
- [ ] **Clicks** on those URLs, then sign-ins by the same users to corporate systems (password reuse).
- [ ] **Look-alike domains** registered since 4 Dec containing `aade`, `taxis`, `gsis`, `govgr`. Feed to takedown.

## Close-out

- [ ] All exposed JVMs patched or mitigated, and verified.
- [ ] Every account with a stuffing success reset and its sessions revoked.
- [ ] Findings mapped to [`../mitre/attack-layer.json`](../mitre/attack-layer.json) and gaps recorded.
