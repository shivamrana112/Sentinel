# SENTINEL - Research Brief

Background research for SENTINEL, a C++ attack-path analysis engine (graph + BFS/DFS/Dijkstra + heap/hash/AVL/trie).
Compiled 2026-12-05. Vendor claims are marked as such. CVE scores were checked against the NVD CVE API (v2.0).

---

## 1. Existing attack-graph / attack-path tools

| Tool / concept | Model | What it presents |
|---|---|---|
| **MulVAL** (Ou et al., Princeton, 2005) | Logic-based: scanner output and configs become Datalog facts. Interaction rules are evaluated on the XSB engine. | A *logical attack graph* with three node types: primitive facts, derived facts and derivation (attack-step) nodes. Academic and open source, and widely reused in research. |
| **NetSPA** (MIT Lincoln Lab) | Reachability + vulnerability attack graphs for large networks. | Multiple-prerequisite graphs and "what can an attacker reach from here". It is the academic ancestor of commercial exposure tools. |
| **BloodHound** (SpecterOps) | Active Directory as a graph. Nodes are users, groups, computers and domains. Edges are relationships such as `MemberOf`, `AdminTo`, `HasSession`, plus ACL-abuse edges (`GenericAll`, `GenericWrite`, `WriteDACL`, `WriteOwner`, `ForceChangePassword`, `AddMembers`). | Its signature query is **"Shortest Paths to Domain Admins"**: right-click the DA group and choose "Shortest paths to here", or start from "owned" principals. Community work adds per-edge-type costs so that "shortest" means "easiest". Defenders use it to lengthen or cut those paths. |
| **Microsoft Defender for Cloud / Security Exposure Management** | Cloud + identity + device graph. Paths run from **entry points** to **target (critical) assets**. | An Attack Path Map showing entry points, vulnerable nodes, targets and **choke points** (nodes where several paths converge), with a "top choke points" list. **Blast-radius** view per asset. Critical Asset Management auto-tags domain controllers, ADFS servers and similar. |
| **Wiz Security Graph** | Cloud resources and their relationships stored as a first-class graph database. | **Toxic combinations**: several individually low-risk issues that together give high likelihood of compromise *and* high business impact. Each combination is surfaced as one critical "Issue" with the path drawn. (vendor) |
| **Orca** | Similar cloud "attack path" graph with business-impact scoring. | Ranked attack paths ending at crown-jewel data. (vendor) |
| **XM Cyber** | Continuous attack-graph simulation toward defined **critical assets**. | **Choke points** where many paths converge. Vendor research claims only ~2% of exposures sit on choke points that lead to critical assets, and that ~20% of choke points expose 10% or more of critical assets. |
| **CAPEC** (MITRE) | Catalogue of attack *patterns* (e.g. CAPEC-66 SQL injection). | Gives a vocabulary for edge/exploit types. It is not a graph tool. |

**Common presentation pattern:** (1) define entry points and crown jewels; (2) compute paths between them; (3) rank the paths; (4) highlight choke points and blast radius; (5) recommend the fix that breaks the most paths.

## 2. Modelling edge weights / exploit difficulty

- **Probability product -> sum of costs.** If each edge has a success probability `p_e`, then path probability is `P = prod p_e`. Minimising `sum(-ln p_e)` is the same as maximising `P`. Since `0 < p <= 1` gives `-ln p >= 0`, the weights are non-negative and **Dijkstra applies**. The FASHION paper (arXiv 1910.07921) derives this log transform. When `p = 0`, substitute a small epsilon or simply drop the edge.
- **CVSS-derived probability.** Papers map the CVSS exploitability sub-score onto `[0,1]`. The v3.1 exploitability formula is
  `Exploitability = 8.22 x AV x AC x PR x UI`, which has a maximum of about 3.89 for AV:N, AC:L, PR:N, UI:N.
  A common normalisation is `p = Exploitability / 3.89`, or `p = BaseScore / 10` as a cruder alternative.
- **Typical metric weights (CVSS v3.1 spec):** AV N=0.85, A=0.62, L=0.55, P=0.2. AC L=0.77, H=0.44. PR N=0.85, L=0.62 (0.68 if scope changed), H=0.27 (0.5 if scope changed). UI N=0.85, R=0.62.
- **Technique-type costs (BloodHound style).** Assign a base cost per edge type, e.g. MemberOf = 0 or 1, valid credentials = low, RDP/SMB with credentials = low, exploit = medium/high. Then adjust the cost by the exploit's CVSS/EPSS.
- **Caveats in the literature.** Weights are estimates, so some work studies the *set of near-optimal paths* (k-shortest) rather than a single path. Cycles complicate "most vulnerable trace" problems, which is why DFS over simple paths needs a visited set.

## 3. Vulnerability prioritisation inputs

**CVSS v3.1 qualitative bands (NVD/FIRST):** None 0.0 · Low 0.1-3.9 · Medium 4.0-6.9 · High 7.0-8.9 · Critical 9.0-10.0.
Note that the score depends on who assigned it. NVD and vendor (CNA) scores can differ: Zerologon is 10.0 from NVD but 5.5 in Microsoft's current record, and ProxyLogon is 9.8 from NVD but 9.1 from Microsoft. Pick one source and state which.

**EPSS (FIRST):** A daily-published probability (0-1) that a CVE will see exploitation activity in the wild in the **next 30 days**, plus a percentile. The probability is the score; the percentile is only a rank. SEI/CMU and NIST have both raised caveats about how accurate and transparent it is.

**CISA KEV:** A catalogue of CVEs with *evidence* of active exploitation. It is the usual way to set a floor, as in "KEV = fix now", with EPSS then ranking the rest.

**SSVC (CERT/CC, CISA variant):** A decision tree rather than a numeric score. Its decision points are:
- **Exploitation:** none / public PoC / active
- **Automatable:** yes / no
- **Technical Impact:** partial / total
- **Mission Prevalence:** minimal / support / essential
- **Public Well-being Impact:** minimal / material / irreversible

Its outcomes are **Track, Track\*, Attend, Act**. CISA's Vulnrichment programme publishes Exploitation, Automatable and Technical Impact values for CVE records.

**Transparent composite risk.** Most products blend four factors:
- severity (CVSS)
- likelihood (EPSS or a KEV flag)
- asset criticality / business impact
- exposure (internet-facing, reachable from the compromised node)

They then explain the contribution of each factor.

## 4. MITRE ATT&CK techniques for typical edges

| ID | Name | One-line meaning (as an edge in Sentinel) |
|---|---|---|
| T1190 | Exploit Public-Facing Application | Initial access by exploiting an internet-facing app (web server, VPN, firewall portal). |
| T1133 | External Remote Services | Initial access or persistence through VPN, RDP gateway or Citrix exposed to the internet. |
| T1078 | Valid Accounts | Using legitimate (stolen or default) credentials to log in. Often a low-cost edge. |
| T1021 | Remote Services | Logging into remote services with valid accounts. |
| T1021.001 | Remote Desktop Protocol | RDP hop between Windows hosts. |
| T1021.002 | SMB/Windows Admin Shares | Admin-share access (C$, ADMIN$) / PsExec-style execution. |
| T1021.004 | SSH | SSH hop, typically Linux/Unix. |
| T1021.006 | Windows Remote Management | WinRM/PowerShell remoting hop. |
| T1210 | Exploitation of Remote Services | Exploiting a software flaw in an internal service (e.g. EternalBlue on SMBv1, BlueKeep on RDP). |
| T1550 | Use Alternate Authentication Material | Reusing hashes, tickets or tokens instead of passwords. |
| T1550.002 | Pass the Hash | Authenticating with an NTLM hash captured from a compromised host. |
| T1570 | Lateral Tool Transfer | Copying tools between internal systems. |
| T1072 | Software Deployment Tools | Abusing SCCM-style tools to execute code on many hosts. One node with a huge fan-out. |

(Lateral Movement tactic = TA0008.)

## 5. Choke points, min-cuts and "what-if" interventions

- **Choke point (industry use):** A node or edge that many entry-to-crown-jewel paths pass through. Microsoft and XM Cyber both rank choke points as the highest-leverage fixes.
- **Critical set / min-cut (academic):** A set of exploits whose removal disconnects every attack path to the goal. A **minimum-cardinality** critical set is NP-hard to find in general attack graphs; a *minimal* one, or a min-cost cut via max-flow on a plain reachability graph, can be found in polynomial time. Wang et al.'s "minimum-cost network hardening" moves the cut to initial conditions (e.g. "disable SMBv1") rather than individual exploits.
- **Budgeted hardening variant:** Harden k elements so that the *shortest* (cheapest) attack path becomes as long as possible. This maps directly onto re-running Dijkstra after each candidate removal.
- **Graph-theory tools usable in an academic engine:**
  - **Articulation points / bridges** (Tarjan, O(V+E), on the undirected projection): a single node or edge whose removal disconnects the graph.
  - **Dominators** (Lengauer-Tarjan) on the directed graph from the compromised source: node `d` dominates target `t` if *every* path from the source to `t` passes through `d`. This is the precise directed definition of a mandatory choke point.
  - **Brute-force what-if:** For each candidate node/edge, remove it, re-run BFS, and count how many critical assets are still reachable. Rank by the reduction. This costs O(V·(V+E)), which is fine for a few hundred nodes and very easy to explain.

## 6. Verified CVEs for synthetic devices

All scores are CVSS v3.1 base scores from the **NVD primary** record (services.nvd.nist.gov API). Vendor/CNA scores are noted where they differ.

| CVE | Name | Product | CVSS v3.1 (NVD) | One-line description |
|---|---|---|---|---|
| CVE-2021-44228 | Log4Shell | Apache Log4j2 2.0-beta9 to 2.15.0 | **10.0** (S:C) | JNDI lookup in logged strings lets an attacker load remote code via LDAP: unauthenticated RCE. |
| CVE-2020-1472 | Zerologon | Windows Server Netlogon (domain controllers) | **10.0** (Microsoft CNA: 5.5) | Netlogon (MS-NRPC) crypto flaw lets an attacker take over the DC machine account, leading to domain admin. |
| CVE-2024-3400 | - | Palo Alto PAN-OS GlobalProtect | **10.0** (S:C, vendor agrees) | Arbitrary file creation leading to OS command injection: unauthenticated root RCE on the firewall. |
| CVE-2019-0708 | BlueKeep | Windows Remote Desktop Services (Win7/2008 era) | **9.8** | Pre-auth RCE via crafted RDP requests. Wormable. |
| CVE-2019-19781 | "Shitrix" | Citrix ADC / Gateway 10.5-13.0 | **9.8** | Path traversal leading to unauthenticated RCE on the VPN/ADC appliance. |
| CVE-2018-13379 | - | Fortinet FortiOS SSL-VPN 5.4-6.0 | **9.8** (Fortinet: 9.1) | Path traversal in the SSL-VPN portal leaks system files, including session credentials. |
| CVE-2021-26855 | ProxyLogon | Microsoft Exchange Server | **9.8** (Microsoft: 9.1) | Server-side request forgery allowing auth bypass. Chained with others for RCE. |
| CVE-2023-34362 | MOVEit | Progress MOVEit Transfer | **9.8** | Unauthenticated SQL injection in the web app, leading to database access/RCE. Mass-exploited by Cl0p. |
| CVE-2022-26134 | - | Atlassian Confluence Server/Data Center | **9.8** | OGNL injection giving unauthenticated RCE. |
| CVE-2022-22965 | Spring4Shell | Spring Framework (Spring MVC/WebFlux on JDK 9+) | **9.8** | Data-binding flaw gives RCE (classic case: WAR deployed on Tomcat). |
| CVE-2017-0144 | EternalBlue | Windows SMBv1 server (MS17-010) | **8.8** (PR:L in NVD v3.1) | Crafted SMBv1 packets give remote code execution. Used by WannaCry/NotPetya. |
| CVE-2021-34527 | PrintNightmare | Windows Print Spooler | **8.8** | Spooler mishandles privileged file operations, so an authenticated user gets SYSTEM-level RCE. |
| CVE-2024-6387 | regreSSHion | OpenSSH sshd (glibc Linux) | **8.1** (AC:H) | Signal-handler race (a regression of CVE-2006-5051) gives unauthenticated root RCE. Hard to exploit. |
| CVE-2023-4966 | CitrixBleed | NetScaler ADC / Gateway | **7.5** (Citrix: 9.4) | Sensitive information disclosure (session tokens) leading to session hijack. |

Edge-case notes for teaching: EternalBlue's NVD v3.1 vector is PR:L, so it scores lower than its real-world impact suggests. regreSSHion's AC:H shows how Attack Complexity lowers the score. CitrixBleed shows NVD and the vendor disagreeing (7.5 vs 9.4).

---

## Design implications for Sentinel

1. **Edge cost = -ln(p).** Store a success probability `p` on each directed edge, where `p = clamp(technique_base x exploit_factor, 0.01, 0.99)` and `exploit_factor = Exploitability_v3.1 / 3.89`. For credential edges (T1078/T1550) use a fixed high `p` such as 0.9. Then Dijkstra's minimum cost is the **most probable** attacker path, and `exp(-cost)` turns it back into a human-readable "path success probability". Display both.
2. **Integer-friendly variant.** If doubles are awkward to show, use `cost = round(100 x -ln p)`. This keeps weights non-negative and the Dijkstra correctness argument clean.
3. **Transparent risk score per device**, used as the AVL key and the min-heap priority:
   `Risk = 10 x [0.40·(CVSS/10) + 0.25·EPSS_or_proxy + 0.15·KEV + 0.20·Criticality/5] x ReachMultiplier`,
   where ReachMultiplier is 1.0 if the device is reachable from the compromised node and 0.5 if not. Print every term so that a viva examiner can recompute any score by hand. A synthetic `EPSS_or_proxy` can be a value you set per CVE, labelled clearly as illustrative.
4. **Bucket output into the CVSS bands** (Low/Medium/High/Critical) and add an SSVC-style action label (Track / Attend / Act) derived from KEV + reachability + criticality. This mirrors real practice without claiming to be SSVC.
5. **Label every edge with an ATT&CK technique ID** (T1190, T1133, T1078, T1021.00x, T1210, T1550.002). Paths then read as a kill chain, e.g. "T1190 -> T1021.002 -> T1550.002 -> DC", instead of anonymous hops.
6. **Blast radius = BFS from the compromised node.** Report the count and list of reachable critical assets, grouped by hop depth (BFS levels). This is the equivalent of the Microsoft/XM "blast radius" view.
7. **Choke-point "what-if" engine (main differentiator).** For each candidate node or edge, remove it virtually, re-run BFS, and measure the drop in reachable critical assets. Also re-run Dijkstra to get the increase in cheapest-path cost. Rank the candidates with the min-heap and output "patch X / segment Y removes N of M critical-asset paths". Optionally add Tarjan articulation points or dominators for a provably mandatory choke point.
8. **DFS simple-path enumeration with a depth cap and a visited set.** This lists *all* routes rather than just the cheapest one, which shows why fixing only the Dijkstra path is not enough (cf. the k-shortest-paths and near-optimal path literature). Report "paths to DC: 7; after fix: 2".
9. **How Sentinel differs from dashboards:** it explains *why* rather than listing CVEs by score. Every number is traceable to a formula, every path to ATT&CK steps, and every recommendation to a measured graph delta. It works offline on synthetic data with deterministic outputs. Its intent is to show what BloodHound, Defender and XM do internally, using only textbook data structures.
10. **Be honest about scope.** State that CVSS from NVD vs vendor can differ (Zerologon 10.0 vs 5.5), that EPSS values in the demo are illustrative, and that the network is synthetic.

---

## Sources

- MulVAL paper (Ou, Govindavajhala, Appel): https://www.cs.princeton.edu/~appel/papers/mulval.pdf
- MulVAL tech report: https://www.cs.princeton.edu/techreports/2005/735.pdf
- Survey of attack tree/graph generation: https://arxiv.org/pdf/2302.14479
- SpecterOps BloodHound: https://specterops.io/bloodhound
- "Not all paths are equal" (weighted BloodHound edges): https://riccardoancarani.github.io/2019-11-08-not-all-paths-are-equal
- SpecterOps Adversary Resilience Methodology: https://specterops.io/blog/2018/02/21/introducing-the-adversary-resilience-methodology-part-one/
- Microsoft Exposure Management - attack paths: https://learn.microsoft.com/en-us/security-exposure-management/work-attack-paths-overview
- Microsoft Learn - attack paths and choke points: https://learn.microsoft.com/en-us/training/modules/identify-security-risks-posture-management/4-identify-attack-paths-choke-points
- Defender for Cloud attack path reference: https://learn.microsoft.com/en-us/azure/defender-for-cloud/attack-path-reference
- Wiz toxic combinations: https://wiz.io/blog/the-anatomy-of-a-toxic-combination-of-risk
- Wiz attack path analysis: https://www.wiz.io/academy/attack-path-analysis
- XM Cyber attack graph analysis: https://xmcyber.com/platform/attack-graph-analysis/
- SecurityWeek on XM choke-point research: https://www.securityweek.com/most-attack-paths-are-dead-ends-but-2-lead-to-critical-assets-report/amp/
- FASHION (log-probability transform): https://arxiv.org/pdf/1910.07921
- MVAT / most vulnerable attack trace (ASU): https://labs.engineering.asu.edu/cnsg/wp-content/uploads/sites/147/2025/07/C66.pdf
- Jha & Wing, minimal attack sets: https://www.cs.columbia.edu/~wing/publications/Jha-Wing02.pdf
- Minimum-cost network hardening patent (Wang/Noel/Jajodia): https://patents.google.com/patent/US7555778
- NVD CVSS v3.1 equations: https://nvd.nist.gov/vuln-metrics/cvss/v3-calculator/v31/equations
- NVD vulnerability metrics (severity bands): https://nvd.nist.gov/cvss.cfm
- Sophos on CVSS prioritisation: https://www.sophos.com/en-us/blog/prioritizing-patching-a-deep-dive-into-frameworks-and-tools-part-1-cvss
- FIRST EPSS: https://www.first.org/epss/
- SEI "Probably Don't Rely on EPSS Yet": https://sei.cmu.edu/blog/probably-dont-rely-on-epss-yet/
- CISA SSVC: https://cisa.gov/ssvc
- CERT/CC SSVC overview: https://certcc.github.io/SSVC/ssvc_overview
- MITRE ATT&CK Lateral Movement (TA0008): https://attack.mitre.org/tactics/TA0008/
- NVD CVE API records used for section 6: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228 (and the same endpoint for CVE-2020-1472, -2024-3400, -2019-0708, -2019-19781, -2018-13379, -2021-26855, -2023-34362, -2022-26134, -2022-22965, -2017-0144, -2021-34527, -2024-6387, -2023-4966)
