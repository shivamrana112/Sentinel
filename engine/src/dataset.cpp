// dataset.cpp — the deterministic synthetic enterprise ("Northwind Logistics").
//
// The core infrastructure is hand-authored so every scenario has a story an
// evaluator can follow. Workstations are generated with a FIXED-SEED SplitMix64
// generator, so the network is identical on every run and every machine.
//
// IMPORTANT: this network is fictional. CVE ids and CVSS v3.x base scores are
// real (NVD), but their presence on these devices is simulated.
#include "sentinel/engine.hpp"

#include <algorithm>
#include <climits>
#include <cstdio>

namespace sentinel {

namespace {
const std::uint64_t kSeed = 0x5E471E1ull;  // "SENTINEL"

const ProtocolInfo kProtocols[] = {
    {"HTTPS", 0.30, "T1190", "Exploit a public-facing or internal web application"},
    {"VPN", 0.30, "T1133", "Use external remote services (VPN) with stolen or forged access"},
    {"RDP", 0.45, "T1021.001", "Remote Desktop with valid or reused credentials"},
    {"SMB", 0.50, "T1021.002", "SMB / Windows admin shares with reused local-admin credentials"},
    {"SSH", 0.40, "T1021.004", "SSH with harvested keys or passwords"},
    {"WinRM", 0.45, "T1021.006", "Windows Remote Management with admin credentials"},
    {"LDAP", 0.25, "T1078.002", "Abuse of domain accounts and directory permissions"},
    {"RPC", 0.35, "T1210", "Exploit a remote service over MS-RPC (e.g. Netlogon)"},
    {"SQL", 0.40, "T1078", "Database login with harvested service-account credentials"},
    {"CRED", 0.75, "T1550.002", "Re-use of cached credential material (pass-the-hash)"},
    {"MGMT", 0.55, "T1072", "Administrative console / management plane control"},
    {"BACKUP", 0.55, "T1072", "Backup agent with privileged access to protected hosts"},
    {"REPL", 0.60, "T1078.002", "Directory replication trust between domain controllers"},
    {"API", 0.35, "T1078.004", "Cloud API with an over-privileged role or token"},
    {"MAIL", 0.20, "T1534", "Internal spear-phishing from a compromised mail system"},
};
} // namespace

const std::vector<ProtocolInfo>& protocolTable() {
    static const std::vector<ProtocolInfo> t(std::begin(kProtocols), std::end(kProtocols));
    return t;
}

const ProtocolInfo* protocolInfo(const std::string& protocol) {
    for (const auto& p : kProtocols)
        if (protocol == p.protocol) return &p;
    return nullptr;
}

// ------------------------------------------------------------------ helpers
int Engine::defineVuln(const VulnDef& d) {
    catalogue_.push_back(d);
    int idx = static_cast<int>(catalogue_.size()) - 1;
    vulnIdIndex_->insert(d.id, idx);
    addSearchEntry("vuln", d.id, -1, idx);
    if (!d.name.empty() && d.name != d.id) addSearchEntry("vuln", d.name, -1, idx);
    return idx;
}

int Engine::vulnDefIndex(const std::string& id) const {
    int idx = -1;
    if (!vulnIdIndex_->find(id, idx)) return -1;
    return idx;
}

int Engine::attachVuln(int vid, const std::string& vulnId, bool patched) {
    int def = vulnDefIndex(vulnId);
    if (def < 0) throw EngineError("unknown vulnerability " + vulnId);
    for (int r : devices_[vid].vulns)
        if (vulnRecords_[r].def == def && vulnRecords_[r].alive) return r;  // no duplicates
    VulnRecord rec;
    rec.id = static_cast<int>(vulnRecords_.size());
    rec.device = vid;
    rec.def = def;
    rec.patched = patched;
    vulnRecords_.push_back(rec);
    devices_[vid].vulns.push_back(rec.id);
    if (!patched) sevTree_->insert({static_cast<int>(std::lround(catalogue_[def].cvss * 10)), rec.id}, rec.id);
    return rec.id;
}

int Engine::putDevice(Device d) {
    int existing = -1;
    if (idIndex_->find(d.id, existing)) throw EngineError("duplicate device id " + d.id);
    if (!d.ip.empty() && ipIndex_->find(d.ip, existing)) throw EngineError("duplicate IP address " + d.ip);
    d.vid = graph_.addVertex();
    if (static_cast<int>(devices_.size()) <= d.vid) devices_.resize(d.vid + 1);
    devices_[d.vid] = d;
    riskKeyOf_.resize(devices_.size(), INT_MIN);
    indexDevice(devices_[d.vid]);
    return d.vid;
}

int Engine::connect(const std::string& from, const std::string& to, const std::string& protocol,
                    const std::string& technique, double baseP) {
    int u = require(from), v = require(to);
    const ProtocolInfo* pi = protocolInfo(protocol);
    if (!pi) throw EngineError("unknown protocol " + protocol);
    if (connectionBetween(u, v)) throw EngineError("connection " + from + " -> " + to + " already exists");
    if (u == v) throw EngineError("a device cannot connect to itself");
    Connection c;
    c.id = static_cast<int>(connections_.size());
    c.from = u;
    c.to = v;
    c.protocol = protocol;
    c.technique = technique.empty() ? pi->technique : technique;
    c.baseP = baseP > 0 ? baseP : pi->baseP;
    const Device& a = devices_[u];
    const Device& b = devices_[v];
    if (a.segment != b.segment) {
        if (a.segment == "INET" || b.segment == "INET") c.via = "FW-EDGE-01";
        else if (a.segment == "CLOUD" || b.segment == "CLOUD") c.via = "Site-to-site VPN";
        else c.via = "FW-INT-01";
    }
    recomputeEdge(c);
    connections_.push_back(c);
    if (!graph_.addEdge(u, v, c.cost, c.id)) throw EngineError("graph rejected edge " + from + " -> " + to);
    return c.id;
}

// --------------------------------------------------------------- catalogue
static void addCatalogue(std::vector<VulnDef>& out) {
    // Real CVEs — CVSS v3.x base scores from NVD (see docs/RESEARCH.md).
    // EPSS values are ILLUSTRATIVE and labelled as such in the UI.
    out = {
        {"CVE-2021-44228", "Log4Shell", "Apache Log4j 2", 10.0, true, 0.97, "HTTPS", "T1190",
         "JNDI lookup in logged strings allows unauthenticated remote code execution.", false},
        {"CVE-2020-1472", "Zerologon", "Windows Netlogon", 10.0, true, 0.97, "RPC", "T1210",
         "Netlogon cryptographic flaw lets an attacker reset the domain controller account.", false},
        {"CVE-2024-3400", "PAN-OS GlobalProtect injection", "Palo Alto PAN-OS", 10.0, true, 0.96, "HTTPS", "T1190",
         "Command injection in the GlobalProtect gateway allows root code execution.", false},
        {"CVE-2019-0708", "BlueKeep", "Windows Remote Desktop", 9.8, true, 0.97, "RDP", "T1210",
         "Pre-authentication RDP flaw allowing remote code execution on legacy Windows.", false},
        {"CVE-2019-19781", "Citrix ADC path traversal", "Citrix ADC / Gateway", 9.8, true, 0.97, "HTTPS", "T1190",
         "Directory traversal leading to unauthenticated remote code execution.", false},
        {"CVE-2018-13379", "FortiOS SSL-VPN file read", "Fortinet FortiOS", 9.8, true, 0.97, "VPN", "T1133",
         "Path traversal exposes SSL-VPN session files containing plaintext credentials.", false},
        {"CVE-2021-26855", "ProxyLogon", "Microsoft Exchange Server", 9.8, true, 0.97, "HTTPS", "T1190",
         "Server-side request forgery enabling authentication bypass on Exchange.", false},
        {"CVE-2023-34362", "MOVEit Transfer SQLi", "Progress MOVEit Transfer", 9.8, true, 0.95, "HTTPS", "T1190",
         "SQL injection in the web application leading to data theft and code execution.", false},
        {"CVE-2022-26134", "Confluence OGNL injection", "Atlassian Confluence", 9.8, true, 0.97, "HTTPS", "T1190",
         "Unauthenticated OGNL injection allowing remote code execution.", false},
        {"CVE-2022-22965", "Spring4Shell", "Spring Framework", 9.8, true, 0.97, "HTTPS", "T1190",
         "Data-binding flaw allowing remote code execution on JDK 9+ deployments.", false},
        {"CVE-2017-0144", "EternalBlue", "Windows SMBv1", 8.8, true, 0.97, "SMB", "T1210",
         "SMBv1 memory corruption allowing remote code execution.", false},
        {"CVE-2021-34527", "PrintNightmare", "Windows Print Spooler", 8.8, true, 0.97, "SMB", "T1210",
         "Print Spooler flaw allowing remote code execution as SYSTEM.", false},
        {"CVE-2024-6387", "regreSSHion", "OpenSSH server", 8.1, false, 0.40, "SSH", "T1210",
         "Signal-handler race condition in sshd allowing unauthenticated code execution.", false},
        {"CVE-2023-4966", "Citrix Bleed", "Citrix NetScaler", 7.5, true, 0.96, "HTTPS", "T1190",
         "Buffer over-read leaks session tokens, enabling session hijacking.", false},
        // Configuration weaknesses: severity is analyst-assigned (synthetic).
        {"SNT-CFG-001", "Cached domain-admin credentials", "Windows endpoint", 8.0, false, 0, "CRED", "T1550.002",
         "A domain administrator logged on interactively; reusable hashes remain in memory.", true},
        {"SNT-CFG-002", "SMB signing not required", "Windows endpoint", 6.5, false, 0, "SMB", "T1557.001",
         "Unsigned SMB allows NTLM relay to this host.", true},
        {"SNT-CFG-003", "Shared local-admin password", "Windows endpoint", 7.2, false, 0, "SMB", "T1078.003",
         "The same local administrator password is reused across workstations (no LAPS).", true},
        {"SNT-CFG-004", "Database default service account", "SQL database", 7.5, false, 0, "SQL", "T1078.001",
         "A default, never-rotated service account can log in to the database.", true},
        {"SNT-CFG-005", "Backup console default credentials", "Backup appliance", 8.6, false, 0, "MGMT", "T1078.001",
         "The backup management console still accepts vendor default credentials.", true},
        {"SNT-CFG-006", "Over-privileged cloud role", "Cloud IAM", 7.7, false, 0, "API", "T1078.004",
         "A workload role grants wildcard storage permissions (s3:*).", true},
        {"SNT-CFG-007", "Outdated endpoint agent", "Windows endpoint", 5.3, false, 0, "LOCAL", "T1562.001",
         "EDR agent is out of support; detections are degraded.", true},
    };
}

// ----------------------------------------------------------------- segments
static std::vector<Segment> makeSegments() {
    // Layout space is 1600 x 980. Zones read left-to-right from the internet
    // inward, so attack paths visually travel "deeper" into the network.
    return {
        {"INET", "Internet", "Untrusted public networks", 20, 360, 150, 260, 0},
        {"DMZ", "Perimeter DMZ", "Internet-facing services behind FW-EDGE-01", 200, 40, 300, 560, 1},
        {"CORP", "Corporate LAN", "Staff workstations (VLAN 30)", 200, 630, 640, 330, 2},
        {"FIN", "Finance LAN", "Finance department workstations (VLAN 40)", 870, 630, 340, 330, 2},
        {"SRV", "Server VLAN", "Directory, application and file services (VLAN 20)", 530, 40, 420, 560, 3},
        {"DATA", "Data centre", "Databases and backup (VLAN 10)", 980, 40, 260, 330, 4},
        {"MGMT", "Management", "Admin jump hosts, hypervisors, monitoring", 980, 400, 260, 200, 4},
        {"CLOUD", "Cloud VPC", "Production cloud account (eu-west-1)", 1270, 40, 310, 920, 3},
    };
}

// ------------------------------------------------------------------ devices
void Engine::buildEnterprise() {
    std::vector<VulnDef> cat;
    addCatalogue(cat);
    for (const auto& d : cat) defineVuln(d);
    segments_ = makeSegments();

    auto D = [&](const char* id, const char* name, const char* host, const char* ip, const char* type,
                 const char* seg, const char* os, const char* owner, const char* role, int crit, double exposure,
                 bool hardened = false) {
        Device d;
        d.id = id; d.name = name; d.hostname = host; d.ip = ip; d.type = type; d.segment = seg;
        d.os = os; d.owner = owner; d.role = role; d.criticality = crit; d.exposure = exposure;
        d.hardened = hardened;
        return putDevice(d);
    };

    // Internet origin (used by Scenario C as the external attacker's starting point)
    D("INTERNET", "Public internet", "internet", "0.0.0.0", "internet", "INET", "-", "-",
      "Untrusted origin for externally initiated attacks", 1, 1.0);

    // Perimeter / DMZ
    int fwEdge = D("FW-EDGE-01", "Perimeter firewall", "fw-edge01.northwind.net", "203.0.113.1", "firewall", "DMZ",
                   "PAN-OS 10.2", "Network Ops", "Internet edge firewall and GlobalProtect gateway", 4, 1.0);
    int vpn = D("VPN-GW-01", "Remote-access VPN", "vpn.northwind.net", "203.0.113.10", "vpn", "DMZ",
                "FortiOS 6.0", "Network Ops", "SSL-VPN for remote staff", 4, 1.0);
    int web = D("WEB-PORTAL-01", "Customer portal", "portal.northwind.net", "203.0.113.20", "web", "DMZ",
                "Ubuntu 20.04 / Java 11", "Digital", "Customer self-service web application", 3, 1.0);
    int mail = D("MAIL-GW-01", "Exchange mail server", "mail.northwind.net", "203.0.113.25", "mail", "DMZ",
                 "Windows Server 2016 / Exchange 2016", "IT Services", "Corporate e-mail and OWA", 4, 1.0);
    int mft = D("MFT-01", "Managed file transfer", "files.northwind.net", "203.0.113.30", "web", "DMZ",
                "Windows Server 2019 / MOVEit", "Operations", "Partner file exchange portal", 3, 1.0);
    int citrix = D("CITRIX-GW-01", "Citrix gateway", "apps.northwind.net", "203.0.113.40", "vpn", "DMZ",
                   "NetScaler 13.0", "IT Services", "Published-application gateway for contractors", 3, 1.0);

    // Core network
    int rtr = D("RTR-CORE-01", "Core router", "rtr-core01.corp.northwind.local", "10.0.0.1", "router", "MGMT",
                "Cisco IOS XE 17.6", "Network Ops", "Routes between all internal VLANs", 4, 0.3);
    int fwInt = D("FW-INT-01", "Internal segmentation firewall", "fw-int01.corp.northwind.local", "10.0.0.2",
                  "firewall", "MGMT", "PAN-OS 10.2", "Network Ops", "Filters traffic between internal VLANs", 4, 0.3);

    // Server VLAN
    int dc1 = D("DC-01", "Primary domain controller", "dc01.corp.northwind.local", "10.20.0.10", "auth", "SRV",
                "Windows Server 2016", "Identity Team", "Active Directory, Kerberos and DNS", 5, 0.4);
    int dc2 = D("DC-02", "Secondary domain controller", "dc02.corp.northwind.local", "10.20.0.11", "auth", "SRV",
                "Windows Server 2022", "Identity Team", "Replica Active Directory domain controller", 5, 0.4, true);
    int erp = D("APP-ERP-01", "ERP application server", "erp01.corp.northwind.local", "10.20.0.30", "server", "SRV",
                "RHEL 8 / Spring Boot", "Finance Systems", "Order-to-cash and invoicing", 4, 0.4);
    int hr = D("APP-HR-01", "HR application server", "hr01.corp.northwind.local", "10.20.0.31", "server", "SRV",
               "Windows Server 2019", "People Team", "Payroll and employee records front-end", 4, 0.3);
    int wiki = D("WIKI-01", "Engineering wiki", "wiki.corp.northwind.local", "10.20.0.40", "server", "SRV",
                 "Ubuntu 20.04 / Confluence 7.13", "Engineering", "Internal documentation and runbooks", 2, 0.4);
    int fs = D("FILE-SRV-01", "File server", "fs01.corp.northwind.local", "10.20.0.50", "server", "SRV",
               "Windows Server 2008 R2", "IT Services", "Departmental shares and logon scripts", 3, 0.3);
    int ps = D("PRINT-SRV-01", "Print server", "print01.corp.northwind.local", "10.20.0.60", "server", "SRV",
               "Windows Server 2016", "IT Services", "Print queues for all offices", 2, 0.3);

    // Data centre
    int dbCust = D("DB-CUST-01", "Customer database", "db-cust01.corp.northwind.local", "10.10.0.20", "database",
                   "DATA", "SQL Server 2017", "Data Platform", "Customer PII and order history (1.2M records)", 5, 0.2);
    int dbFin = D("DB-FIN-01", "Finance ledger database", "db-fin01.corp.northwind.local", "10.10.0.21", "database",
                  "DATA", "Oracle 19c", "Finance Systems", "General ledger and payment runs", 5, 0.2);
    int backup = D("BACKUP-01", "Backup server", "backup01.corp.northwind.local", "10.10.0.40", "backup", "DATA",
                   "Windows Server 2019 / Veeam", "IT Services", "Nightly backups of all servers", 5, 0.2);

    // Management
    int jump = D("JUMP-01", "Admin jump host", "jump01.corp.northwind.local", "10.5.0.10", "server", "MGMT",
                 "Windows Server 2008 R2", "IT Services", "Privileged access workstation for administrators", 4, 0.3);
    int esx = D("ESX-01", "Virtualisation cluster", "vcenter.corp.northwind.local", "10.5.0.20", "hypervisor", "MGMT",
                "VMware vSphere 7", "IT Services", "Hosts the server and database VMs", 5, 0.2);
    int siem = D("SIEM-01", "Security monitoring", "siem.corp.northwind.local", "10.5.0.30", "siem", "MGMT",
                 "Ubuntu 22.04", "Security Ops", "Log collection and detection", 3, 0.2, true);

    // Cloud
    int bastion = D("CLD-BASTION-01", "Cloud bastion", "bastion.prod.northwind.cloud", "172.31.0.10", "cloud",
                    "CLOUD", "Amazon Linux 2023 / OpenSSH 9.6", "Platform Team", "SSH entry point to production VPC",
                    3, 0.9);
    int k8s = D("CLD-K8S-01", "Kubernetes cluster", "k8s.prod.northwind.cloud", "172.31.1.20", "cloud", "CLOUD",
                "EKS 1.27", "Platform Team", "Runs customer-facing microservices", 4, 0.5);
    int s3 = D("CLD-S3-ARCHIVE", "Cloud archive bucket", "archive.prod.northwind.cloud", "172.31.2.30", "storage",
               "CLOUD", "S3", "Platform Team", "Off-site copies of backups and exports", 5, 0.3);

    // Named workstations with a role in the story
    int helpdesk = D("WS-HELPDESK-01", "Helpdesk workstation", "ws-hd01.corp.northwind.local", "10.30.1.5",
                     "workstation", "CORP", "Windows 10 22H2", "IT Helpdesk", "Used by helpdesk staff for user support",
                     2, 0.3);
    int dev1 = D("WS-DEV-01", "Developer workstation", "ws-dev01.corp.northwind.local", "10.30.2.10", "workstation",
                 "CORP", "Ubuntu 22.04", "Engineering", "Platform engineer laptop with cloud access", 2, 0.3);

    // ---- generated workstations (fixed seed)
    SplitMix64 rng(kSeed);
    const char* corpOwners[] = {"Sales", "Marketing", "Operations", "Logistics", "Customer Care", "Legal"};
    const char* osPool[] = {"Windows 10 22H2", "Windows 11 23H2", "Windows 10 21H2", "Windows 7 SP1"};
    std::vector<int> corpWs, finWs;
    for (int i = 1; i <= 12; ++i) {
        char id[32], host[64], ip[32];
        std::snprintf(id, sizeof id, "WS-CORP-%02d", i);
        std::snprintf(host, sizeof host, "ws-corp%02d.corp.northwind.local", i);
        std::snprintf(ip, sizeof ip, "10.30.0.%d", 20 + i);
        int osPick = rng.range(0, 9);  // ~10% legacy Windows 7
        const char* os = osPick == 9 ? osPool[3] : osPool[osPick % 3];
        const char* owner = corpOwners[rng.range(0, 5)];
        std::string name = std::string(owner) + " workstation";
        int v = D(id, name.c_str(), host, ip, "workstation", "CORP", os, owner, "Staff endpoint", 1, 0.3);
        corpWs.push_back(v);
    }
    for (int i = 1; i <= 6; ++i) {
        char id[32], host[64], ip[32];
        std::snprintf(id, sizeof id, "WS-FIN-%02d", i);
        std::snprintf(host, sizeof host, "ws-fin%02d.corp.northwind.local", i);
        std::snprintf(ip, sizeof ip, "10.40.0.%d", 10 + i);
        int osPick = rng.range(0, 2);
        int v = D(id, "Finance workstation", host, ip, "workstation", "FIN", osPool[osPick], "Finance",
                  i == 1 ? "Accounts-payable clerk endpoint (phishing target)" : "Finance analyst endpoint", 2, 0.3);
        finWs.push_back(v);
    }

    // ---- vulnerabilities on named infrastructure
    attachVuln(fwEdge, "CVE-2024-3400");
    attachVuln(vpn, "CVE-2018-13379");
    attachVuln(web, "CVE-2021-44228");
    attachVuln(mail, "CVE-2021-26855");
    attachVuln(mft, "CVE-2023-34362");
    attachVuln(citrix, "CVE-2019-19781");
    attachVuln(citrix, "CVE-2023-4966");
    attachVuln(dc1, "CVE-2020-1472");
    attachVuln(dc1, "CVE-2021-34527");
    attachVuln(dc2, "CVE-2020-1472", true);  // patched replica: shows patched records
    attachVuln(erp, "CVE-2022-22965");
    attachVuln(wiki, "CVE-2022-26134");
    attachVuln(fs, "CVE-2017-0144");
    attachVuln(fs, "SNT-CFG-002");
    attachVuln(ps, "CVE-2021-34527");
    attachVuln(dbCust, "SNT-CFG-004");
    attachVuln(dbFin, "SNT-CFG-004");
    attachVuln(backup, "SNT-CFG-005");
    attachVuln(jump, "CVE-2019-0708");
    attachVuln(bastion, "CVE-2024-6387");
    attachVuln(k8s, "SNT-CFG-006");
    attachVuln(helpdesk, "SNT-CFG-001");
    attachVuln(helpdesk, "SNT-CFG-003");
    attachVuln(dev1, "SNT-CFG-007");

    // ---- seeded workstation weaknesses
    for (int v : corpWs) {
        if (rng.unit() < 0.55) attachVuln(v, "SNT-CFG-003");
        if (rng.unit() < 0.35) attachVuln(v, "SNT-CFG-002");
        if (rng.unit() < 0.25) attachVuln(v, "SNT-CFG-007");
        if (devices_[v].os == "Windows 7 SP1") attachVuln(v, "CVE-2019-0708");
    }
    for (int v : finWs) {
        if (rng.unit() < 0.5) attachVuln(v, "SNT-CFG-003");
        if (rng.unit() < 0.4) attachVuln(v, "SNT-CFG-002");
    }

    // ---- connections: directed "attacker could move from -> to"
    // Internet ingress
    connect("INTERNET", "WEB-PORTAL-01", "HTTPS");
    connect("INTERNET", "VPN-GW-01", "VPN");
    connect("INTERNET", "MAIL-GW-01", "HTTPS");
    connect("INTERNET", "MFT-01", "HTTPS");
    connect("INTERNET", "CITRIX-GW-01", "HTTPS");
    connect("INTERNET", "FW-EDGE-01", "HTTPS");
    connect("INTERNET", "CLD-BASTION-01", "SSH", "T1133");
    // Perimeter devices onward
    connect("FW-EDGE-01", "RTR-CORE-01", "MGMT");
    connect("FW-EDGE-01", "FW-INT-01", "MGMT");
    connect("VPN-GW-01", "WS-HELPDESK-01", "RDP");
    connect("VPN-GW-01", "APP-ERP-01", "HTTPS");
    connect("VPN-GW-01", "JUMP-01", "RDP");
    connect("WEB-PORTAL-01", "APP-ERP-01", "HTTPS");
    connect("WEB-PORTAL-01", "DB-CUST-01", "SQL");
    connect("MAIL-GW-01", "DC-01", "LDAP", "T1078.002", 0.55);  // Exchange holds broad AD rights
    connect("MFT-01", "DB-CUST-01", "SQL");
    connect("MFT-01", "FILE-SRV-01", "SMB");
    connect("CITRIX-GW-01", "APP-HR-01", "RDP");
    connect("CITRIX-GW-01", "JUMP-01", "RDP");
    // Network core
    connect("RTR-CORE-01", "FW-INT-01", "MGMT");
    connect("FW-INT-01", "RTR-CORE-01", "MGMT");
    connect("RTR-CORE-01", "SIEM-01", "SSH");
    // Mail delivers to a few users (internal phishing)
    connect("MAIL-GW-01", "WS-FIN-01", "MAIL");
    connect("MAIL-GW-01", "WS-HELPDESK-01", "MAIL");
    // Corporate workstations
    for (std::size_t i = 0; i < corpWs.size(); ++i) {
        const std::string id = devices_[corpWs[i]].id;
        connect(id, "FILE-SRV-01", "SMB");
        connect(id, "PRINT-SRV-01", "SMB");
        connect(id, "DC-01", "LDAP");
        if (i % 3 == 0) connect(id, "WIKI-01", "HTTPS");
        // Lateral peer movement where a shared local-admin password exists (seeded)
        int peer = corpWs[(i + 1 + rng.range(0, 3)) % corpWs.size()];
        if (peer != corpWs[i] && !connectionBetween(corpWs[i], peer)) connect(id, devices_[peer].id, "SMB");
    }
    connect("WS-HELPDESK-01", "DC-01", "CRED");  // cached domain-admin hashes
    connect("WS-HELPDESK-01", "JUMP-01", "RDP");
    connect("WS-HELPDESK-01", "FILE-SRV-01", "SMB");
    for (int i = 0; i < 4; ++i) connect("WS-HELPDESK-01", devices_[corpWs[i * 3]].id, "RDP");
    connect("WS-DEV-01", "CLD-BASTION-01", "SSH");
    connect("WS-DEV-01", "CLD-K8S-01", "API");
    connect("WS-DEV-01", "WIKI-01", "HTTPS");
    connect("WS-DEV-01", "DC-01", "LDAP");
    // Finance workstations
    for (std::size_t i = 0; i < finWs.size(); ++i) {
        const std::string id = devices_[finWs[i]].id;
        connect(id, "APP-ERP-01", "HTTPS");
        connect(id, "FILE-SRV-01", "SMB");
        connect(id, "DC-01", "LDAP");
        if (i < 3) connect(id, "DB-FIN-01", "SQL");  // analysts with direct ledger access
        int peer = finWs[(i + 1 + rng.range(0, 1)) % finWs.size()];
        if (peer != finWs[i] && !connectionBetween(finWs[i], peer)) connect(id, devices_[peer].id, "SMB");
    }
    connect("WS-FIN-01", "WS-HELPDESK-01", "RDP");  // remote-assist session left enabled
    // Servers
    connect("FILE-SRV-01", "BACKUP-01", "BACKUP");
    connect("FILE-SRV-01", "DC-01", "SMB");
    connect("PRINT-SRV-01", "DC-01", "SMB", "T1187", 0.45);  // spooler-coerced authentication
    connect("WIKI-01", "APP-ERP-01", "CRED", "T1552.001", 0.6);  // credentials pasted into runbooks
    connect("WIKI-01", "JUMP-01", "CRED", "T1552.001", 0.5);
    connect("APP-ERP-01", "DB-FIN-01", "SQL");
    connect("APP-ERP-01", "DB-CUST-01", "SQL");
    connect("APP-HR-01", "DC-01", "RPC");  // server VLAN may reach Netlogon RPC
    connect("APP-HR-01", "DB-CUST-01", "SQL");
    // Domain controllers: domain admin = control of every domain-joined host
    connect("DC-01", "DC-02", "REPL");
    connect("DC-02", "DC-01", "REPL");
    connect("DC-01", "FILE-SRV-01", "WinRM");
    connect("DC-01", "APP-ERP-01", "WinRM");
    connect("DC-01", "APP-HR-01", "WinRM");
    connect("DC-01", "BACKUP-01", "WinRM");
    connect("DC-01", "JUMP-01", "RDP");
    connect("DC-01", "DB-FIN-01", "WinRM");
    connect("DC-01", "DB-CUST-01", "WinRM");
    connect("DC-01", "ESX-01", "MGMT", "T1078.002");  // vCenter trusts AD admins
    connect("DC-01", "SIEM-01", "WinRM");
    // Management plane
    connect("JUMP-01", "DC-01", "RPC");
    connect("JUMP-01", "ESX-01", "MGMT");
    connect("JUMP-01", "RTR-CORE-01", "SSH");
    connect("JUMP-01", "FW-INT-01", "SSH");
    connect("JUMP-01", "BACKUP-01", "MGMT");
    connect("JUMP-01", "SIEM-01", "HTTPS");
    connect("ESX-01", "DB-CUST-01", "MGMT");
    connect("ESX-01", "DB-FIN-01", "MGMT");
    connect("ESX-01", "APP-ERP-01", "MGMT");
    connect("ESX-01", "DC-01", "MGMT");
    // Backup: backup operators can restore any protected system
    connect("BACKUP-01", "DB-FIN-01", "BACKUP");
    connect("BACKUP-01", "DB-CUST-01", "BACKUP");
    connect("BACKUP-01", "DC-01", "BACKUP", "T1003.003");  // NTDS.dit restore
    connect("BACKUP-01", "CLD-S3-ARCHIVE", "API");
    // Cloud
    connect("CLD-BASTION-01", "CLD-K8S-01", "SSH");
    connect("CLD-K8S-01", "CLD-S3-ARCHIVE", "API");
    connect("CLD-K8S-01", "APP-ERP-01", "HTTPS");

    (void)rtr; (void)fwInt; (void)dbCust; (void)dbFin; (void)s3; (void)siem; (void)hr; (void)dc2;
    (void)web; (void)mail; (void)mft; (void)citrix; (void)ps; (void)wiki; (void)erp; (void)fs;
    (void)backup; (void)jump; (void)esx; (void)bastion; (void)k8s; (void)helpdesk; (void)dev1; (void)vpn;

    recomputeAllEdges();
    layoutDevices();
}

// Deterministic grid layout inside each segment zone.
void Engine::layoutDevices() {
    for (const Segment& s : segments_) {
        std::vector<int> members;
        for (const Device& d : devices_)
            if (d.alive && d.segment == s.key) members.push_back(d.vid);
        if (members.empty()) continue;
        int n = static_cast<int>(members.size());
        double aspect = s.w / s.h;
        int cols = 1;
        while (cols * static_cast<int>(std::ceil(cols / aspect)) < n) ++cols;
        if (cols > n) cols = n;
        int rows = (n + cols - 1) / cols;
        double cw = s.w / cols, ch = s.h / rows;
        for (int i = 0; i < n; ++i) {
            int r = i / cols, c = i % cols;
            // Stagger odd rows a little so straight edges do not overlap nodes.
            double stagger = (r % 2 == 1 && cols > 1) ? cw * 0.25 : 0;
            devices_[members[i]].x = s.x + cw * (c + 0.5) + stagger * ((c % 2) ? -1 : 1) * 0.5;
            devices_[members[i]].y = s.y + 28 + (ch - 28 / static_cast<double>(rows)) * (r + 0.5);
        }
    }
}

// ---------------------------------------------------------------- scenarios
Json Engine::scenarios() const {
    Json list = Json::array();
    auto add = [&](const char* id, const char* title, const char* summary, const char* start,
                   const char* question, const char* expected, Json steps) {
        Json s;
        s["id"] = id;
        s["title"] = title;
        s["summary"] = summary;
        s["start"] = start;
        s["question"] = question;
        s["expected"] = expected;
        s["steps"] = std::move(steps);
        list.push(std::move(s));
    };
    Json a = Json::array();
    a.push("Load scenario: WS-FIN-01 is marked as compromised (simulated phishing).");
    a.push("Run the investigation: hash lookup, BFS blast radius, DFS path census, Dijkstra paths.");
    a.push("Follow the most probable path to the domain controller and the finance ledger.");
    a.push("Open the investigation queue to watch the min-heap extract targets in priority order.");
    add("A", "Compromised finance workstation",
        "A finance clerk opened a malicious invoice. Their workstation WS-FIN-01 is treated as compromised.",
        "WS-FIN-01", "How far could an attacker move laterally, and which crown-jewel assets are exposed?",
        "The legacy file server (EternalBlue) is the easiest pivot; PrintNightmare then exposes DC-01, and "
        "domain control puts both databases, the backup server and the hypervisor within reach.",
        std::move(a));
    Json b = Json::array();
    b.push("Load scenario: focus asset DB-CUST-01 (customer PII).");
    b.push("Reverse reachability: BFS on the transposed graph lists every device that can reach it.");
    b.push("Inspect internet-facing entry points and the cheapest route from each.");
    b.push("Compare shortest, most probable and highest-exposure paths from the internet.");
    add("B", "Exposed customer database",
        "DB-CUST-01 holds 1.2M customer records and accepts a default service account. Who can reach it?",
        "DB-CUST-01", "Which systems could reach the customer database, and through which entry points?",
        "The customer portal (Log4Shell) reaches it in one SQL hop; the MOVEit transfer server and many "
        "internal systems also have routes.",
        std::move(b));
    Json c = Json::array();
    c.push("Load scenario: the public internet is the attacker origin.");
    c.push("Investigate to capture the baseline blast radius.");
    c.push("Apply the recommended interventions: patch Log4Shell, Zerologon, isolate the jump host, "
           "block SMB from workstations to servers.");
    c.push("Compare before/after: reachable devices, exposed crown jewels and path counts drop.");
    add("C", "Security intervention",
        "An external attacker targets the perimeter. Measure exposure, then apply fixes and quantify the reduction.",
        "INTERNET", "Which fixes reduce exposure most, and by how much?",
        "Patching and segmentation cut the number of attack paths to crown jewels and raise the cheapest path cost.",
        std::move(c));
    return list;
}

Json Engine::loadScenario(const std::string& id) {
    if (id != "A" && id != "B" && id != "C" && id != "BLANK")
        throw EngineError("unknown scenario '" + id + "' (expected A, B or C)");
    resetState();
    buildEnterprise();
    scenario_ = id;
    record("scenario", "Scenario " + id + " loaded",
           "Synthetic enterprise network built from fixed seed 0x5E471E1: " + std::to_string(graph_.vertexCount()) +
               " devices, " + std::to_string(graph_.edgeCount()) + " connections.");
    refreshRisk(nullptr);  // baseline risk index before any compromise
    if (id == "A") setCompromised("WS-FIN-01", true);
    if (id == "C") setCompromised("INTERNET", true);
    setBaseline();
    Json r;
    r["scenario"] = id;
    r["devices"] = graph_.vertexCount();
    r["connections"] = graph_.edgeCount();
    return r;
}

} // namespace sentinel
