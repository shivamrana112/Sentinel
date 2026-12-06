// model.hpp — domain records (devices, vulnerabilities, connections) and the
// transparent scoring formulas. Every number Sentinel shows is computed here
// from inputs that are themselves visible in the UI.
#pragma once

#include <cmath>
#include <cstdint>
#include <string>
#include <vector>

namespace sentinel {

// ------------------------------------------------------------ vulnerabilities
// A catalogue entry. Real CVEs carry their NVD CVSS v3.x base score; entries
// with synthetic == true are configuration weaknesses (e.g. cached domain-admin
// credentials) whose severity is analyst-assigned on the same 0-10 scale.
struct VulnDef {
    std::string id;          // "CVE-2021-44228" or "SNT-CFG-001"
    std::string name;        // "Log4Shell"
    std::string product;
    double cvss = 0;         // 0..10
    bool kev = false;        // listed in CISA Known Exploited Vulnerabilities
    double epss = 0;         // illustrative only (labelled as such in the UI)
    std::string service;     // protocol the weakness is reachable over, "LOCAL" if none
    std::string technique;   // MITRE ATT&CK technique id
    std::string summary;
    bool synthetic = false;
};

// One vulnerability present on one device.
struct VulnRecord {
    int id = -1;
    int device = -1;  // vertex id
    int def = -1;     // index into the catalogue
    bool patched = false;
    bool alive = true;
};

// --------------------------------------------------------------------- devices
struct Device {
    int vid = -1;               // graph vertex id
    std::string id;             // "DC-01"
    std::string name;           // "Primary domain controller"
    std::string hostname;       // "dc01.corp.northwind.local"
    std::string ip;             // "10.20.0.10"
    std::string type;           // workstation, server, auth, database, ...
    std::string segment;        // segment key
    std::string os;
    std::string owner;
    std::string role;           // one-line description of what it does
    int criticality = 2;        // 1 (low) .. 5 (crown jewel)
    double exposure = 0.3;      // 0..1 (1 = internet facing)
    bool hardened = false;      // MFA / EDR enforced
    std::string status = "normal";  // normal | compromised | isolated
    double x = 0, y = 0;        // deterministic layout position
    std::vector<int> vulns;     // VulnRecord ids
    bool alive = true;
    bool userAdded = false;
};

// ----------------------------------------------------------------- connections
struct Connection {
    int id = -1;
    int from = -1, to = -1;     // vertex ids
    std::string protocol;       // RDP, SMB, SSH, HTTPS, SQL, LDAP, ...
    std::string technique;      // ATT&CK id
    std::string via;            // control point the traffic crosses ("" = same segment)
    double baseP = 0.4;         // probability before vulnerabilities / hardening
    bool userDisabled = false;  // disabled by an intervention or the user
    bool inspected = false;     // crosses a newly added inspection firewall
    bool alive = true;
    // Derived (recomputed whenever the network changes)
    double p = 0.4;
    double cost = 0.9;
    std::vector<int> enablingVulns;  // VulnRecord ids that raised p
};

struct Segment {
    std::string key, name, description;
    double x, y, w, h;  // zone rectangle in layout space
    int trust;          // 0 = untrusted .. 4 = most trusted
};

// ------------------------------------------------------------------- formulas
struct ProtocolInfo {
    const char* protocol;
    double baseP;
    const char* technique;
    const char* meaning;
};

// Base success probability of a hop, before vulnerabilities, by protocol.
const ProtocolInfo* protocolInfo(const std::string& protocol);
const std::vector<ProtocolInfo>& protocolTable();

inline double clampP(double p) { return p < 0.01 ? 0.01 : (p > 0.99 ? 0.99 : p); }
// Edge cost used by Dijkstra. Summing -ln(p) along a path = -ln(product of p),
// so the minimum-cost path is the MOST PROBABLE path, and exp(-cost) recovers
// the path's estimated success probability.
inline double costOf(double p) { return -std::log(clampP(p)); }

struct RiskBreakdown {
    double severity = 0;     // S: max open CVSS / 10
    double criticality = 0;  // C: criticality / 5
    double reach = 0;        // R: exp(-cheapest cost from compromised set)
    double kev = 0;          // K: 1 if an open KEV vulnerability exists
    double exposure = 0;     // E: exposure 0..1
    double downstream = 0;   // D: fraction of network this device can reach
    double score = 0;        // 0..100
    std::string action;      // Act / Attend / Track
};

// Weights (sum to 1). Kept as named constants so docs and UI quote the same values.
constexpr double W_SEVERITY = 0.30, W_CRITICALITY = 0.20, W_REACH = 0.20, W_KEV = 0.10,
                 W_EXPOSURE = 0.10, W_DOWNSTREAM = 0.10;
constexpr double V_CVSS = 0.40, V_CRITICALITY = 0.20, V_REACH = 0.20, V_KEV = 0.10, V_EXPOSURE = 0.10;

inline void finishRisk(RiskBreakdown& r) {
    r.score = 100.0 * (W_SEVERITY * r.severity + W_CRITICALITY * r.criticality + W_REACH * r.reach +
                       W_KEV * r.kev + W_EXPOSURE * r.exposure + W_DOWNSTREAM * r.downstream);
    r.score = std::round(r.score * 10) / 10;
    r.action = r.score >= 65 ? "Act" : (r.score >= 40 ? "Attend" : "Track");
}

inline double vulnPriority(double cvss, double critNorm, double reach, bool kev, double exposure) {
    double s = 100.0 * (V_CVSS * cvss / 10.0 + V_CRITICALITY * critNorm + V_REACH * reach +
                        V_KEV * (kev ? 1.0 : 0.0) + V_EXPOSURE * exposure);
    return std::round(s * 10) / 10;
}

inline std::string severityBand(double cvss) {
    if (cvss >= 9.0) return "Critical";
    if (cvss >= 7.0) return "High";
    if (cvss >= 4.0) return "Medium";
    if (cvss > 0) return "Low";
    return "None";
}

// ------------------------------------------------------- deterministic PRNG
// SplitMix64: tiny, fast and — unlike std::uniform_int_distribution — gives
// identical sequences on every compiler and platform, so the generated
// network is byte-for-byte reproducible.
class SplitMix64 {
public:
    explicit SplitMix64(std::uint64_t seed) : s_(seed) {}
    std::uint64_t next() {
        std::uint64_t z = (s_ += 0x9E3779B97F4A7C15ull);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        return z ^ (z >> 31);
    }
    int range(int lo, int hi) { return lo + static_cast<int>(next() % static_cast<std::uint64_t>(hi - lo + 1)); }
    double unit() { return static_cast<double>(next() >> 11) / 9007199254740992.0; }

private:
    std::uint64_t s_;
};

} // namespace sentinel
