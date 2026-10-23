export const demoSummary = {
  window_hours: 24,
  total_events: 1842,
  attack_events: 217,
  unique_source_ips: 48,
  ssh_events: 23,
  ssh_login_attempts: 16,
  ssh_commands: 7,
  network_events: 286,
  suricata_alerts: 19,
  ml_inferences: 164,
  ml_alerts: 31,
  ml_average_confidence: 0.927,
  network_last_seen: new Date(Date.now() - 18_000).toISOString(),
  by_ml_label: [
    { name: "Benign", count: 133 },
    { name: "Recon", count: 13 },
    { name: "DDoS", count: 9 },
    { name: "DoS", count: 6 },
    { name: "BruteForce", count: 3 },
  ],
  by_network_protocol: [
    { name: "TCP", count: 172 },
    { name: "UDP", count: 87 },
    { name: "ICMP", count: 27 },
  ],
  by_vulnerability: [
    { name: "brute_force", count: 72 },
    { name: "sql_injection", count: 51 },
    { name: "reflected_xss", count: 34 },
    { name: "path_traversal", count: 27 },
    { name: "command_injection", count: 18 },
    { name: "stored_xss", count: 15 },
    { name: "ssh_login_attempt", count: 16 },
    { name: "ssh_command", count: 7 },
  ],
  by_severity: [
    { name: "critical", count: 91 },
    { name: "high", count: 126 },
    { name: "info", count: 1625 },
  ],
  by_sensor: [
    { name: "web-honeypot-01", count: 1819 },
    { name: "ssh-honeypot-01", count: 23 },
    { name: "ids-ml-windows-01", count: 164 },
    { name: "suricata-windows-01", count: 122 },
  ],
  top_sources: [
    { name: "203.0.113.42", count: 86 },
    { name: "198.51.100.27", count: 62 },
    { name: "192.0.2.14", count: 38 },
  ],
  top_paths: [
    { name: "/auth/login", count: 96 },
    { name: "/tra-cuu", count: 44 },
    { name: "/download", count: 31 },
  ],
  timeline: Array.from({ length: 12 }, (_, index) => ({
    timestamp: new Date(Date.now() - (11 - index) * 2 * 3600_000).toISOString(),
    count: [4, 8, 7, 12, 18, 13, 21, 31, 27, 42, 23, 11][index],
  })),
};

const vulnerabilities = ["brute_force", "sql_injection", "reflected_xss", "path_traversal"];
const paths = ["/auth/login", "/tra-cuu", "/download", "/diagnostics"];

export const demoEvents = {
  total: 24,
  limit: 50,
  offset: 0,
  items: Array.from({ length: 12 }, (_, index) => {
    const isSsh = index >= 9;
    return ({
    id: `demo-event-${index + 1}`,
    source_event_id: `source-${index + 1}`,
    sensor_id: isSsh ? "ssh-honeypot-01" : "web-honeypot-01",
    observed_at: new Date(Date.now() - index * 18 * 60_000).toISOString(),
    received_at: new Date(Date.now() - index * 18 * 60_000 + 500).toISOString(),
    event_type: "attack",
    vulnerability: isSsh ? (index === 11 ? "ssh_command" : "ssh_login_attempt") : vulnerabilities[index % vulnerabilities.length],
    severity: index % 3 === 0 ? "critical" : "high",
    source_ip: ["203.0.113.42", "198.51.100.27", "192.0.2.14"][index % 3],
    forwarded_for: "",
    method: isSsh ? "SSH" : (index % 2 ? "GET" : "POST"),
    path: isSsh ? (index === 11 ? "/ssh/cowrie.command.input" : "/ssh/cowrie.login.failed") : paths[index % paths.length],
    status_code: 200,
    payload: `contained demo payload ${index + 1}`,
    signals: [`detector:${(index % 4) + 1}`],
    outcome: isSsh ? (index === 11 ? "command_executed_in_emulated_shell" : "ssh_login_failed") : "contained_and_observed",
    request_metadata: { user_agent: "Research client" },
    event_sha256: `demo-sha256-${index + 1}`,
    });
  }),
};
