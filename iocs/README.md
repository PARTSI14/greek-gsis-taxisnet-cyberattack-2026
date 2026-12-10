# Indicators

**As of 10 December 2026, no technical indicators (IPs, domains, hashes, tool names) have been published** for
the attack on GSIS / Taxisnet. Officials said only that attack traffic came from European IP addresses
through VPNs. This folder does not invent IOCs to fill the gap.

[`observables.csv`](observables.csv) holds what is public and useful:

- the suspected vulnerability (CVE-2026-114938, Java4Shell), **not confirmed** as the entry point;
- the **legitimate** official domains, as an allowlist for the phishing query (KQL-10): anything else
  that claims to be ΑΑΔΕ or Taxisnet is suspect.

Behaviour detections in [`../detections/`](../detections/) matter more than indicators here. Update this file
if the government, ΕΑΚ or a vendor publishes IOCs.
