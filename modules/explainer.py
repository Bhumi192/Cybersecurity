"""
Threat explanation engine.

For every classified flow this module produces a human-readable explanation
covering four areas:
  1. Why it was flagged  — which flow features drove the decision
  2. Evidence summary    — the actual numeric values that looked suspicious
  3. Possible impact     — what an attacker could achieve with this traffic
  4. Defensive actions   — concrete steps to investigate or block the threat
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Attack-category knowledge base
# ---------------------------------------------------------------------------

_CATEGORY_KNOWLEDGE: dict[str, dict] = {
    "DoS": {
        "description": "Denial of Service attack — floods the target to exhaust resources.",
        "indicators": ["Very high flow byte/packet rate", "Many packets in short duration",
                       "Unusual flag patterns (many SYN or PSH flags)", "Asymmetric forward/backward traffic"],
        "impact": [
                "Target service becomes unavailable to legitimate users",
                "Server CPU and memory exhausted",
                "Network bandwidth consumed",
                "Potential cascading failures in dependent services",
        ],
        "actions": [
            "Block the source IP at the firewall immediately",
            "Enable rate-limiting on the targeted port",
            "Check whether the destination service is still responding",
            "Alert the network operations team",
            "Review firewall logs for other suspicious IPs from the same subnet",
        ],
    },
    "DDoS": {
        "description": "Distributed Denial of Service — coordinated flood from multiple sources.",
        "indicators": ["Extremely high packet rate", "Traffic arrives from many source IPs",
                       "Short, uniform packet sizes (reflection/amplification)", "UDP or ICMP floods"],
        "impact": [
            "Complete service outage for all users",
            "Upstream bandwidth saturation",
            "Collateral impact on network neighbours",
            "Difficulty distinguishing legitimate from attack traffic",
        ],
        "actions": [
            "Activate upstream DDoS mitigation or scrubbing service",
            "Apply null-routing (black-hole) to the targeted IP",
            "Contact ISP to filter traffic upstream",
            "Enable connection-rate limiting and SYN cookies",
            "Preserve flow logs for incident response and legal action",
        ],
    },
    "PortScan": {
        "description": "Port scanning — attacker probing open ports to map your attack surface.",
        "indicators": ["Connections to many different destination ports",
                       "Very few packets per flow (1–3)", "Many RST/FIN flags",
                       "Sequential or random destination port pattern"],
        "impact": [
            "Attacker learns which services are running and their versions",
            "Open ports may be targeted for exploitation in follow-up attacks",
            "Precursor activity — often followed by targeted exploit attempts",
        ],
        "actions": [
            "Block the scanning source IP at the perimeter firewall",
            "Review which ports are open and close unnecessary ones",
            "Enable port-scan detection on your IDS/IPS",
            "Check whether any scanned services have known vulnerabilities",
            "Monitor for follow-up connection attempts from the same IP",
        ],
    },
    "BruteForce": {
        "description": "Brute-force authentication attack — repeated login attempts.",
        "indicators": ["Many short TCP flows to the same destination port",
                       "Port 21 (FTP), 22 (SSH), or 3389 (RDP)",
                       "High SYN and ACK flag counts", "Regular timing intervals"],
        "impact": [
            "Successful credential guess grants full remote access",
            "Compromised account can be used as pivot point inside the network",
            "Account lockouts may disrupt legitimate users",
        ],
        "actions": [
            "Temporarily block the source IP",
            "Enable account lockout after N failed attempts",
            "Enforce multi-factor authentication on SSH/FTP/RDP",
            "Change passwords for accounts targeted during the attack window",
            "Consider moving SSH to a non-standard port",
        ],
    },
    "WebAttack": {
        "description": "Web application attack — SQL injection, XSS, or brute-force on HTTP.",
        "indicators": ["HTTP/HTTPS traffic (port 80 or 443)",
                       "Long payload sizes in forward direction",
                       "Unusual packet-length variance", "Many PSH flags"],
        "impact": [
            "Database exfiltration via SQL injection",
            "Session hijacking via XSS payload execution",
            "Authentication bypass",
            "Defacement or malware injection into served pages",
        ],
        "actions": [
            "Deploy or tune a Web Application Firewall (WAF)",
            "Review application logs for SQL error messages or XSS strings",
            "Block the source IP at the web server or load balancer",
            "Patch the application and update input validation",
            "Scan your database for unexpected schema or data changes",
        ],
    },
    "Infiltration": {
        "description": "Infiltration / lateral movement — attacker already inside the network.",
        "indicators": ["Internal-to-internal traffic on unusual ports",
                       "Low packet count but long duration", "Encrypted or tunnelled payload"],
        "impact": [
            "Attacker may have established a persistent foothold",
            "Sensitive data at risk of exfiltration",
            "Lateral movement to other internal hosts",
            "Credential harvesting from memory or disk",
        ],
        "actions": [
            "Isolate the suspected compromised host immediately",
            "Capture a memory image before rebooting",
            "Revoke credentials that may have been stored on the host",
            "Scan all internal hosts for indicators of compromise (IOCs)",
            "Engage your incident response team",
        ],
    },
    "Botnet": {
        "description": "Botnet command-and-control (C2) communication.",
        "indicators": ["Periodic, regular-interval connections to external IP",
                       "Unusual destination port or domain", "Encrypted short bursts",
                       "Low byte count but persistent sessions"],
        "impact": [
            "Host is under remote attacker control",
            "May participate in DDoS attacks against third parties",
            "Sensitive data or credentials may be exfiltrated",
            "Host may be used to attack other internal systems",
        ],
        "actions": [
            "Isolate the host from the network immediately",
            "Block the C2 destination IP/domain at the firewall and DNS",
            "Run a full malware scan and check for persistence mechanisms",
            "Re-image the host after preserving forensic evidence",
            "Review all hosts that communicated with the same C2 address",
        ],
    },
    "Unknown": {
        "description": "Suspicious traffic with no specific attack category identified.",
        "indicators": ["Unusual packet size distribution",
                       "Abnormal flag combinations", "Unexpected protocol behaviour"],
        "impact": [
            "Potential reconnaissance or early-stage intrusion",
            "May be a novel or evasive attack technique",
        ],
        "actions": [
            "Capture and inspect full packet contents",
            "Cross-reference source IP with threat intelligence feeds",
            "Monitor for repeated behaviour from the same source",
            "Consider blocking the source IP as a precaution",
        ],
    },
}

# ---------------------------------------------------------------------------
# Feature-level suspicious value thresholds
# ---------------------------------------------------------------------------

_FEATURE_RULES: list[dict] = [
    {
        "features": ["flow_packets_s", "fwd_packets_s"],
        "condition": lambda v: v > 10_000,
        "label": "Extremely high packet rate",
        "detail": lambda v, f: f"{f} = {v:,.0f} packets/s (normal web traffic is typically < 1,000)",
    },
    {
        "features": ["flow_bytes_s"],
        "condition": lambda v: v > 5_000_000,
        "label": "Very high byte rate",
        "detail": lambda v, f: f"flow_bytes_s = {v:,.0f} B/s — unusually large volume",
    },
    {
        "features": ["syn_flag_count"],
        "condition": lambda v: v > 5,
        "label": "High SYN flag count",
        "detail": lambda v, f: f"syn_flag_count = {v:.0f} — may indicate SYN flood",
    },
    {
        "features": ["rst_flag_count"],
        "condition": lambda v: v > 3,
        "label": "High RST flag count",
        "detail": lambda v, f: f"rst_flag_count = {v:.0f} — many aborted connections (port scan indicator)",
    },
    {
        "features": ["fin_flag_count"],
        "condition": lambda v: v > 5,
        "label": "High FIN flag count",
        "detail": lambda v, f: f"fin_flag_count = {v:.0f} — many connection teardowns",
    },
    {
        "features": ["total_fwd_packets"],
        "condition": lambda v: v > 500,
        "label": "Very large forward packet count",
        "detail": lambda v, f: f"total_fwd_packets = {v:.0f} — high one-sided traffic volume",
    },
    {
        "features": ["total_backward_packets"],
        "condition": lambda v: v < 2,
        "label": "No server response packets",
        "detail": lambda v, f: f"total_backward_packets = {v:.0f} — destination may not be responding (flood or scan)",
    },
    {
        "features": ["flow_duration"],
        "condition": lambda v: v < 1000,
        "label": "Extremely short flow duration",
        "detail": lambda v, f: f"flow_duration = {v:.0f} µs — flow lasted under 1 ms (scan or flood pattern)",
    },
    {
        "features": ["fwd_packet_length_mean"],
        "condition": lambda v: v < 10,
        "label": "Very small average packet size",
        "detail": lambda v, f: f"fwd_packet_length_mean = {v:.1f} bytes — tiny packets typical of port scans",
    },
    {
        "features": ["destination_port"],
        "condition": lambda v: v in {22, 23, 21, 3389, 445, 139, 1433, 3306},
        "label": "Sensitive destination port",
        "detail": lambda v, f: f"destination_port = {v:.0f} — this port hosts a commonly targeted service",
    },
    {
        "features": ["down_up_ratio"],
        "condition": lambda v: v > 20,
        "label": "Highly asymmetric traffic ratio",
        "detail": lambda v, f: f"down_up_ratio = {v:.1f} — much more data received than sent (possible exfiltration or amplification)",
    },
    {
        "features": ["psh_flag_count"],
        "condition": lambda v: v > 20,
        "label": "High PSH flag count",
        "detail": lambda v, f: f"psh_flag_count = {v:.0f} — many immediate-delivery flags (web attack or data exfiltration)",
    },
    {
        "features": ["urg_flag_count"],
        "condition": lambda v: v > 0,
        "label": "URG flags present",
        "detail": lambda v, f: f"urg_flag_count = {v:.0f} — URG flags are rarely seen in legitimate traffic",
    },
    {
        "features": ["packet_length_variance"],
        "condition": lambda v: v > 100_000,
        "label": "Very high packet length variance",
        "detail": lambda v, f: f"packet_length_variance = {v:,.0f} — erratic packet sizes suggesting crafted payloads",
    },
]

# ---------------------------------------------------------------------------
# Port → service name map
# ---------------------------------------------------------------------------

_PORT_SERVICES: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 1433: "MSSQL", 1521: "Oracle DB", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP-alt", 8443: "HTTPS-alt", 27017: "MongoDB",
}


# ---------------------------------------------------------------------------
# Main public function
# ---------------------------------------------------------------------------

def explain_flow(flow: dict, features: dict | None = None) -> dict:
    """
    Generate a full threat explanation for one classified flow.

    Parameters
    ----------
    flow     : row from live_captures table (dict with predicted_label,
               confidence, src_ip, dst_ip, protocol, etc.)
    features : optional dict of the 77 flow features used for prediction

    Returns
    -------
    dict with keys: why_flagged, evidence, impact, actions, severity_label,
                    category, description, confidence_pct, risk_level
    """
    predicted  = flow.get("predicted_label", "Normal")
    confidence = float(flow.get("confidence") or 0)
    category   = flow.get("attack_category") or _infer_category(flow, features)
    protocol   = flow.get("protocol", "Unknown")
    dst_port   = int(flow.get("dst_port") or 0)
    src_ip     = flow.get("src_ip", "Unknown")
    dst_ip     = flow.get("dst_ip", "Unknown")
    pkt_count  = int(flow.get("packet_count") or 0)
    duration   = float(flow.get("duration_us") or 0)

    service    = _PORT_SERVICES.get(dst_port, f"port {dst_port}")
    knowledge  = _CATEGORY_KNOWLEDGE.get(category, _CATEGORY_KNOWLEDGE["Unknown"])

    # ── Why flagged ──────────────────────────────────────────────────────────
    why_flagged: list[str] = []

    if predicted == "Attack":
        why_flagged.append(
            f"The ML model assigned an attack probability of {confidence:.1%}, "
            f"which exceeds the detection threshold."
        )
        if category and category != "Unknown":
            why_flagged.append(
                f"Traffic pattern matches known {category} attack characteristics: "
                f"{knowledge['description']}"
            )
        why_flagged.append(
            f"Flow details: {protocol} from {src_ip} → {dst_ip} ({service}), "
            f"{pkt_count} packets over {_fmt_duration(duration)}."
        )
    else:
        why_flagged.append(
            f"Flow was classified as Normal with {confidence:.1%} confidence."
        )
        why_flagged.append(
            f"No attack patterns were detected in the {protocol} flow from {src_ip} → {dst_ip}."
        )

    # ── Evidence from feature values ──────────────────────────────────────────
    evidence: list[str] = []
    if features:
        for rule in _FEATURE_RULES:
            for feat in rule["features"]:
                val = features.get(feat)
                if val is None:
                    continue
                try:
                    fval = float(val)
                    if rule["condition"](fval):
                        evidence.append(rule["detail"](fval, feat))
                except (TypeError, ValueError):
                    pass

    if not evidence:
        if predicted == "Attack":
            evidence = [
                f"Combined flow statistics (packet rates, flag counts, timing) "
                f"matched attack patterns with {confidence:.1%} confidence.",
                f"Protocol: {protocol}, Destination: {service}, Packets: {pkt_count}",
            ]
        else:
            evidence = [
                f"All flow features (rates, flags, timing) were within normal ranges.",
                f"Protocol: {protocol}, Destination: {service}, Packets: {pkt_count}",
            ]

    # ── Impact ───────────────────────────────────────────────────────────────
    impact = knowledge["impact"] if predicted == "Attack" else [
        "No immediate threat identified.",
        "Continue monitoring for changes in traffic pattern.",
    ]

    # ── Defensive actions ────────────────────────────────────────────────────
    actions = knowledge["actions"] if predicted == "Attack" else [
        "No action required at this time.",
        "Review periodically if the same source appears repeatedly.",
    ]

    # ── Risk level ───────────────────────────────────────────────────────────
    if predicted != "Attack":
        risk_level = "none"
        severity_label = "Normal"
    elif confidence >= 0.85:
        risk_level = "critical"
        severity_label = "Critical"
    elif confidence >= 0.60:
        risk_level = "high"
        severity_label = "High"
    elif confidence >= 0.30:
        risk_level = "medium"
        severity_label = "Medium"
    else:
        risk_level = "low"
        severity_label = "Low"

    return {
        "flow_id":        flow.get("id"),
        "predicted":      predicted,
        "category":       category,
        "confidence_pct": f"{confidence:.1%}",
        "risk_level":     risk_level,
        "severity_label": severity_label,
        "description":    knowledge["description"] if predicted == "Attack" else "Normal network flow.",
        "why_flagged":    why_flagged,
        "evidence":       evidence[:8],   # cap to keep modal readable
        "indicators":     knowledge.get("indicators", []),
        "impact":         impact,
        "actions":        actions,
        "flow_summary": {
            "src_ip":    src_ip,
            "dst_ip":    dst_ip,
            "protocol":  protocol,
            "service":   service,
            "packets":   pkt_count,
            "duration":  _fmt_duration(duration),
        },
    }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _infer_category(flow: dict, features: dict | None) -> str:
    """Best-guess attack category from flow metadata when not stored."""
    dst_port = int(flow.get("dst_port") or 0)
    protocol = (flow.get("protocol") or "").upper()
    pkt_count = int(flow.get("packet_count") or 0)
    duration  = float(flow.get("duration_us") or 0)

    if dst_port in {22, 21, 3389, 23} and pkt_count > 20:
        return "BruteForce"
    if dst_port in {80, 443, 8080, 8443}:
        return "WebAttack"
    if protocol == "UDP" and pkt_count > 100:
        return "DDoS"
    if protocol == "TCP" and pkt_count <= 3 and duration < 5000:
        return "PortScan"
    if pkt_count > 200 and duration < 10_000:
        return "DoS"
    return "Unknown"


def _fmt_duration(us: float) -> str:
    """Format microsecond duration as a human-readable string."""
    if us < 1_000:
        return f"{us:.0f} µs"
    if us < 1_000_000:
        return f"{us/1_000:.1f} ms"
    return f"{us/1_000_000:.2f} s"
