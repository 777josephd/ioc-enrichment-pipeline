# IOC Enrichment Pipeline — Automated Threat Intelligence Enrichment and Response

**Date:** April 2026  
**Tools:** n8n · Splunk · VirusTotal API v3 · AbuseIPDB API v2 · ip-api.com · Ansible · Windows Firewall · Sysmon · MITRE ATT&CK  
**MITRE ATT&CK:** T1071.001 Application Layer Protocol: Web Protocols

---

## Objective

Extend the existing Splunk → n8n SOAR pipeline with automated IOC enrichment and response. When Splunk detects an outbound connection to an external IP via Sysmon Event ID 3, the pipeline automatically queries three threat intelligence sources, scores the indicator against a weighted risk model, and takes automated action based on the result — without analyst intervention.

---

## Infrastructure

| Component | IP | Role |
|---|---|---|
| Splunk | 10.0.10.20 | SIEM — detects Sysmon Event ID 3, fires webhook |
| n8n | 10.0.20.100:5678 | SOAR — enrichment pipeline runtime |
| Rocky Linux | 10.0.10.105 | Ansible control node |
| Windows DC | 10.0.10.10 | Remediation target — Windows Firewall block rule applied |
| VirusTotal API v3 | — | Malicious detection count, reputation score, community votes |
| AbuseIPDB API v2 | — | Abuse confidence score, total reports, TOR status |
| ip-api.com | — | Country, ISP, ASN, geolocation context |

---

## Pipeline Architecture

```
Splunk Alert (Sysmon EventID 3 — External IP)
    ↓
n8n Webhook (POST /webhook/splunk-enrich)
    ↓
Indicator Node (extracts DestinationIp from Splunk payload)
    ↓
┌─────────────────────────────────────────┐
│ Parallel Enrichment (three sources)     │
│   VirusTotal Lookup                     │
│   AbuseIPDB Lookup                      │
│   IP-API Lookup                         │
└─────────────────────────────────────────┘
    ↓
Merge 1 → Merge 2 (flatten to single item)
    ↓
Parse and Score (JavaScript Code node)
    ↓
Risk Threshold Branch (IF node)
    ↓
┌─────────────────────┬───────────────────────────┐
│ HIGH / CRITICAL     │ MEDIUM / LOW              │
│ Ansible Block       │ Splunk Notable Event      │
│ via WinRM HTTPS     │ soc-lab-notable index     │
└─────────────────────┴───────────────────────────┘
```
<img width="1482" height="786" alt="8" src="https://github.com/user-attachments/assets/25fd7d37-d2f3-446a-94b4-8d558fac4a17" />

---

## Detection Logic — Splunk Alert

**Search name:** `[Enrichment] External IP Connection Detected`  
**Index:** sysmon-ad  
**Event ID:** 3 — Network Connection

```spl
index=sysmon-ad EventCode=3
| where NOT match(DestinationIp, "^10\.")
| where NOT match(DestinationIp, "^172\.(1[6-9]|2[0-9]|3[0-1])\.")
| where NOT match(DestinationIp, "^192\.168\.")
| where NOT match(DestinationIp, "^127\.")
| where NOT match(DestinationIp, "^224\.")
| where NOT match(DestinationIp, "^239\.")
| where NOT match(DestinationIp, "^255\.")
| table _time, SourceIp, DestinationIp, Image, User, Computer
```

Filters all RFC 1918 private ranges, loopback, and multicast — passing only routable external destination IPs to the enrichment pipeline.

**Alert configuration:**

| Field | Value |
|---|---|
| Type | Real-time |
| Trigger | Once, throttled 60 seconds |
| Severity | High |
| Action | Webhook POST to `http://10.0.20.100:5678/webhook/splunk-enrich` |

---

## Enrichment APIs

### VirusTotal API v3
- **Endpoint:** `https://www.virustotal.com/api/v3/ip_addresses/{indicator}`
- **Authentication:** Header — `x-apikey`
- **Fields extracted:** `last_analysis_stats.malicious`, `last_analysis_stats.suspicious`, `reputation`, `total_votes.malicious`, `country`, `as_owner`

### AbuseIPDB API v2
- **Endpoint:** `https://api.abuseipdb.com/api/v2/check?ipAddress={indicator}&maxAgeInDays=90`
- **Authentication:** Header — `Key`
- **Fields extracted:** `abuseConfidenceScore`, `totalReports`, `isTor`, `isp`

### ip-api.com
- **Endpoint:** `http://ip-api.com/json/{indicator}`
- **Authentication:** None — free tier, no key required
- **Fields extracted:** `country`, `city`, `regionName`, `as`, `isp`

---

## Risk Scoring Model

| Factor | Calculation | Max Points |
|---|---|---|
| VT malicious detections | count × 5 | 40 |
| VT negative reputation | abs(reputation) / 5 | 20 |
| AbuseIPDB confidence score | (score / 100) × 25 | 25 |
| AbuseIPDB total reports | 1 per report | 10 |
| TOR exit node | flat bonus | 5 |
| **Total possible** | | **100** |

**Risk classification thresholds:**

| Score | Level |
|---|---|
| 70–100 | CRITICAL |
| 40–69 | HIGH |
| 20–39 | MEDIUM |
| 0–19 | LOW |

---

## Parse and Score — Code Node (JavaScript)

```javascript
const item = $input.all()[0].json;

// VirusTotal fields
const vtData = item.data.attributes;
const vtMalicious = vtData.last_analysis_stats.malicious;
const vtSuspicious = vtData.last_analysis_stats.suspicious;
const vtReputation = vtData.reputation;
const vtCountry = vtData.country;
const vtAsOwner = vtData.as_owner;
const vtVotes = item.data.attributes.total_votes;
const vtVotesMalicious = vtVotes.malicious;

// AbuseIPDB fields
const abuseScore = item.data.abuseConfidenceScore;
const abuseTotalReports = item.data.totalReports;
const abuseIsTor = item.data.isTor;
const abuseISP = item.data.isp;

// IP-API fields
const ipCountry = item.country;
const ipCity = item.city;
const ipRegion = item.regionName;
const ipASN = item.as;
const ipISP = item.isp;

// Indicator
const indicator = item.data.ipAddress;

// Risk scoring
let riskScore = 0;
riskScore += Math.min(vtMalicious * 5, 40);
if (vtReputation < 0) {
  riskScore += Math.min(Math.abs(vtReputation) / 5, 20);
}
riskScore += Math.round((abuseScore / 100) * 25);
riskScore += Math.min(abuseTotalReports, 10);
if (abuseIsTor) { riskScore += 5; }
riskScore = Math.min(Math.round(riskScore), 100);

// Risk classification
let riskLevel;
if (riskScore >= 70) { riskLevel = 'CRITICAL'; }
else if (riskScore >= 40) { riskLevel = 'HIGH'; }
else if (riskScore >= 20) { riskLevel = 'MEDIUM'; }
else { riskLevel = 'LOW'; }

return [{
  json: {
    indicator,
    risk_score: riskScore,
    risk_level: riskLevel,
    virustotal: {
      malicious_detections: vtMalicious,
      suspicious_detections: vtSuspicious,
      reputation: vtReputation,
      community_votes_malicious: vtVotesMalicious,
      country: vtCountry,
      as_owner: vtAsOwner
    },
    abuseipdb: {
      confidence_score: abuseScore,
      total_reports: abuseTotalReports,
      is_tor: abuseIsTor,
      isp: abuseISP
    },
    ip_api: {
      country: ipCountry,
      city: ipCity,
      region: ipRegion,
      asn: ipASN,
      isp: ipISP
    }
  }
}];
```

---

## Automated Response — HIGH / CRITICAL Branch

When risk level is HIGH or CRITICAL, n8n SSHes to Rocky Linux and executes the Ansible playbook via WinRM HTTPS to the Windows DC.

**Ansible playbook — block-malicious-ip.yml:**

```yaml
---
- name: Block Malicious IP via Windows Firewall
  hosts: windows
  gather_facts: no

  vars:
    indicator: "{{ indicator }}"

  tasks:
    - name: Create outbound block rule for malicious IP
      community.windows.win_firewall_rule:
        name: "BLOCK_IOC_{{ indicator }}"
        remoteip: "{{ indicator }}"
        direction: out
        action: Block
        state: present
        enabled: yes
        description: "Blocked by IOC Enrichment Pipeline — automated response"
```

**n8n SSH node command:**

```bash
source /home/merlin/ansible-venv/bin/activate && ansible-playbook /home/merlin/ansible-lab/capstone1/block-malicious-ip.yml -i /home/merlin/ansible-lab/inventory.ini --extra-vars "indicator={{ $('Parse and Score').item.json.indicator }}"
```

**Why outbound blocking:** The threat model targets C2 communication and data exfiltration. By the time Sysmon logs the connection, initial contact has already occurred. Blocking outbound severs the C2 channel — preventing command receipt, payload delivery, and exfiltration — without alerting the attacker that they have been detected.

**Verify firewall rule on DC:**

```powershell
Get-NetFirewallRule | Where-Object {$_.DisplayName -like "BLOCK_IOC*"} | Select DisplayName, Enabled, Direction, Action
```

---

## Analyst Review — MEDIUM / LOW Branch

When risk level is MEDIUM or LOW, n8n POSTs a structured notable event to Splunk via HTTP Event Collector (HEC) over HTTPS on port 8088. The event lands in the dedicated `soc-lab-notable` index — separate from raw telemetry indexes to maintain data architecture integrity.

**HEC configuration:**

| Field | Value |
|---|---|
| Token name | n8n-enrichment |
| Source | ioc_enrichment_pipeline |
| Source type | _json |
| Index | soc-lab-notable |
| SSL | Enabled |

**Verify notable events in Splunk:**

```spl
index=soc-lab-notable
| table _time, indicator, risk_level, risk_score, status, country, asn
```

---

## Validation Results

| Indicator | Risk Score | Risk Level | Branch | Result |
|---|---|---|---|---|
| 218.92.0.113 | 41 | HIGH | True | Ansible executed — Windows Firewall rule created |
| 185.220.101.45 | 41 | HIGH | True | Ansible executed — Windows Firewall rule created |
| 8.8.8.8 | 4 | LOW | False | Splunk notable event created in soc-lab-notable |

<img width="1483" height="786" alt="high" src="https://github.com/user-attachments/assets/18938170-ab47-4fb7-99b3-a8606fd20c14" />

**Scoring breakdown — 218.92.0.113 (Chinanet CN):**

| Factor | Value | Points |
|---|---|---|
| VT malicious detections | 6 × 5 | 30 |
| VT reputation -55 | 55 / 5 | 11 |
| AbuseIPDB confidence | 0% | 0 |
| AbuseIPDB total reports | 0 | 0 |
| TOR | false | 0 |
| **Total** | | **41 — HIGH** |

<img width="1536" height="785" alt="2" src="https://github.com/user-attachments/assets/af8d0dd5-49b9-49ee-9b84-a3034b328145" />

<img width="1536" height="908" alt="4-1" src="https://github.com/user-attachments/assets/e8785a7f-f65d-479e-9727-9b3f7b542e67" />

**Scoring breakdown — 185.220.101.45 (TOR exit node):**

| Factor | Value | Points |
|---|---|---|
| AbuseIPDB confidence | High | 25 |
| AbuseIPDB total reports | Significant | 10 |
| TOR | true | 5 |
| VT detections | Variable | 1 |
| **Total** | | **41 — HIGH** |

<img width="1536" height="785" alt="3" src="https://github.com/user-attachments/assets/56270bd1-064d-4539-82ba-2e6b42988289" />

<img width="1536" height="786" alt="6" src="https://github.com/user-attachments/assets/6e0550d8-7649-4502-bc01-31b424a9a819" />

<img width="1536" height="785" alt="5" src="https://github.com/user-attachments/assets/3dd2fb65-4660-487b-abbe-b94042b5e208" />

---

## Defense in Depth Note

During live testing, Atomic Red Team T1071.001 (Malicious User Agents — C2 simulation) was blocked at execution by Microsoft Defender on the CIS-hardened Windows DC. This confirms host-based defenses are functioning correctly. The IOC enrichment pipeline operates as a complementary network-layer detection and response capability — providing automated triage for indicators that reach the network layer, independent of endpoint-based prevention.

<img width="1536" height="910" alt="7" src="https://github.com/user-attachments/assets/26629d8a-1a61-4f98-86a1-41d82c170f97" />

---

## Issues Encountered

| Issue | Resolution |
|---|---|
| Shodan free tier blocks host lookup endpoint | Replaced with ip-api.com — provides ASN, ISP, geolocation context at no cost |
| AbuseIPDB query parameter not passing via UI | Appended parameters directly to URL as query string |
| n8n Merge node accepts two inputs maximum | Chained two Merge nodes to combine three API sources |
| Merge output flattened to single item | Rewrote Code node access pattern from indexed items to single root object |
| VT total_votes path incorrect | Corrected from data.total_votes to data.attributes.total_votes |
| Splunk HEC SSL mismatch | Enabled Allow Unauthorized Certificates in n8n HTTP Request node |
| Atomic Red Team T1071.001 blocked by Defender | Accepted curl-based validation — Defender block documented as defense in depth |

---

## Resume Bullets

> Built parallel IOC enrichment pipeline in n8n integrating VirusTotal API v3, AbuseIPDB API v2, and ip-api.com; implemented weighted risk scoring model across five threat signal factors; HIGH/CRITICAL indicators trigger Ansible playbook via WinRM HTTPS to enforce Windows Firewall outbound block rules on Windows DC; MEDIUM/LOW indicators generate Splunk notable events in dedicated soc-lab-notable index for analyst review — full triage decision executed without analyst intervention

> Designed parallel SOAR architecture routing three simultaneous API enrichment calls through chained Merge nodes into a unified risk scoring Code node; threshold-based IF branching separates automated remediation from analyst review queue — modular pipeline extension of existing Splunk → n8n infrastructure

> Authored Splunk real-time alert filtering RFC 1918, loopback, and multicast ranges from Sysmon Event ID 3 telemetry to isolate routable external destination IPs for automated enrichment; events ingested into dedicated soc-lab-notable index maintaining separation between raw telemetry and analytical pipeline outputs
