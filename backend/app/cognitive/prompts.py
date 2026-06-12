def build_threat_prompt(alert: dict, rag_context: str) -> str:
    features = alert.get("features", {})
    return f"""You are CyberBrain IDS, an expert security analyst. Analyze this network anomaly alert and provide a concise, actionable report in markdown.

## Alert Data
- Source IP: {alert.get('src_ip', 'unknown')}
- Destination IP: {alert.get('dst_ip', 'unknown')}
- Destination Port: {alert.get('dst_port', 'unknown')}
- Anomaly Score: {alert.get('score', 0):.2f}
- Severity: {alert.get('severity', 'unknown')}
- Packet Rate: {features.get('packet_rate', 0):.1f} pps
- SYN Ratio: {features.get('syn_ratio', 0):.2f}
- Port Diversity: {features.get('port_diversity', 0)}
- Protocol: {features.get('dominant_protocol', 'unknown')}

## Retrieved Security Context (MITRE ATT&CK / CVE)
{rag_context}

## Required Output Format
Provide your analysis using exactly these markdown sections:

### Threat Summary
(1-2 sentences describing the likely attack)

### MITRE ATT&CK Mapping
(Technique ID and name, e.g. T1110 - Brute Force)

### Evidence
(Bullet points citing specific feature values)

### Recommended Mitigations
(Actionable steps from the context above)

### Confidence Rationale
(Why this severity level is appropriate)
"""


def build_followup_prompt(
    alert: dict,
    rag_context: str,
    question: str,
    prior_report: str | None = None,
    history: list[dict] | None = None,
) -> str:
    features = alert.get("features", {})
    history_block = ""
    if history:
        lines = []
        for turn in history[-6:]:
            role = turn.get("role", "user")
            content = turn.get("content", "")
            if content:
                lines.append(f"**{role.title()}:** {content}")
        if lines:
            history_block = "\n\n## Prior Conversation\n" + "\n\n".join(lines)

    report_block = ""
    if prior_report and prior_report.strip():
        report_block = f"\n\n## Initial Threat Analysis\n{prior_report.strip()}"

    return f"""You are CyberBrain IDS, an expert security analyst. Answer the analyst's follow-up question about a specific live alert. Use the retrieved MITRE/CVE knowledge and alert data. Be concise, accurate, and actionable. Use markdown when helpful.

## Alert Data
- Source IP: {alert.get('src_ip', 'unknown')}
- Destination IP: {alert.get('dst_ip', 'unknown')}
- Destination Port: {alert.get('dst_port', 'unknown')}
- Anomaly Score: {alert.get('score', 0):.2f}
- Severity: {alert.get('severity', 'unknown')}
- Packet Rate: {features.get('packet_rate', 0):.1f} pps
- SYN Ratio: {features.get('syn_ratio', 0):.2f}
- Port Diversity: {features.get('port_diversity', 0)}
- Protocol: {features.get('dominant_protocol', 'unknown')}
{report_block}{history_block}

## Retrieved Security Context (MITRE ATT&CK / CVE)
{rag_context}

## Analyst Question
{question}

Answer the question directly. Cite relevant MITRE techniques or mitigations from the retrieved context when applicable. If the context does not cover the question, say so and answer from general security knowledge while tying back to this alert's features.
"""
