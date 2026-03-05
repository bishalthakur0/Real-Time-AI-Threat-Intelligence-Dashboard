"""
Real-Time AI Threat Intelligence Dashboard
==========================================
AI Explanation Service — explainer.py

Consumes threat-alerts from Kafka, calls OpenAI or Anthropic API
to generate plain-English explanations, then re-publishes enriched
alerts to Kafka: ai-explanations

Falls back to pre-written templates when no API key is set.
"""

import os
import json
import time
import logging
import urllib.request
import urllib.error

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [AI-SERVICE] %(levelname)s %(message)s"
)
log = logging.getLogger(__name__)

KAFKA_BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
IN_TOPIC        = "threat-alerts"
OUT_TOPIC       = "ai-explanations"
AI_PROVIDER     = os.getenv("AI_PROVIDER", "mock").lower()  # openai | anthropic | mock
OPENAI_KEY      = os.getenv("OPENAI_API_KEY", "")
ANTHROPIC_KEY   = os.getenv("ANTHROPIC_API_KEY", "")

# Only generate explanations for these severities (cost control)
EXPLAIN_SEVERITIES = {"HIGH", "CRITICAL"}

# Cache so we don't re-call API for same threat type
_explanation_cache: dict[str, dict] = {}


# ── Prompt builder ────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """You are a cybersecurity expert assistant inside a real-time
threat intelligence dashboard. When given a network threat alert, respond with
a concise JSON object containing:
- "what_is_it": 1-2 sentences explaining the attack in plain English
- "why_dangerous": 1-2 sentences on the risk
- "what_attacker_wants": 1 sentence on attacker's goal
- "recommended_action": 2-3 concrete steps for the defender
- "severity_explanation": why this severity level was assigned

Respond ONLY with valid JSON. No markdown, no backticks."""


def build_prompt(alert: dict) -> str:
    return f"""Threat Alert Received:
- Type: {alert['threat_type']}
- Severity: {alert['severity']}
- Source IP: {alert['src_ip']}
- Target IP: {alert['dst_ip']}
- Description: {alert['description']}
- Evidence: {json.dumps(alert.get('evidence', {}), indent=2)}
- Confidence: {alert.get('confidence', 0):.0%}

Generate a security explanation for this alert."""


# ── AI provider calls ─────────────────────────────────────────────────────────

def call_openai(prompt: str) -> dict:
    payload = json.dumps({
        "model": "gpt-4o-mini",
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user",   "content": prompt},
        ],
        "max_tokens": 400,
        "temperature": 0.3,
    }).encode("utf-8")

    req = urllib.request.Request(
        "https://api.openai.com/v1/chat/completions",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {OPENAI_KEY}",
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read())
    text = data["choices"][0]["message"]["content"].strip()
    return json.loads(text)


def call_anthropic(prompt: str) -> dict:
    payload = json.dumps({
        "model": "claude-sonnet-4-20250514",
        "max_tokens": 400,
        "system": SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": prompt}],
    }).encode("utf-8")

    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages",
        data=payload,
        headers={
            "Content-Type":      "application/json",
            "x-api-key":         ANTHROPIC_KEY,
            "anthropic-version": "2023-06-01",
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read())
    text = data["content"][0]["text"].strip()
    return json.loads(text)


# ── Template fallback ─────────────────────────────────────────────────────────

TEMPLATES = {
    "PORT_SCAN": {
        "what_is_it":          "A port scan is a technique where an attacker systematically probes a target machine by sending connection requests to many ports to discover which services are running.",
        "why_dangerous":       "Port scans are typically the first step in an attack — the attacker is mapping your network to find entry points and vulnerable services.",
        "what_attacker_wants": "To identify open ports and running services to plan a targeted exploit or intrusion.",
        "recommended_action":  "1. Block the source IP at the firewall immediately. 2. Review which services are exposed on the target IP. 3. Enable port-scan detection in your IDS/IPS.",
        "severity_explanation":"Port scans are HIGH severity as they indicate active reconnaissance — an attack is being planned.",
    },
    "SSH_BRUTE_FORCE": {
        "what_is_it":          "SSH brute force is when an attacker repeatedly attempts to log into an SSH server by trying many username/password combinations automatically.",
        "why_dangerous":       "A successful brute force gives the attacker full remote command-line access to the server — complete compromise.",
        "what_attacker_wants": "To gain unauthorized remote access to the server for data theft, ransomware deployment, or pivoting deeper into the network.",
        "recommended_action":  "1. Block the source IP immediately with iptables/ufw. 2. Enable fail2ban to auto-ban repeated failures. 3. Disable password auth and use SSH keys only.",
        "severity_explanation":"CRITICAL because a single successful attempt gives full server access.",
    },
    "DDOS_FLOOD": {
        "what_is_it":          "A Distributed Denial of Service (DDoS) flood overwhelms a target server with massive amounts of traffic, making it unavailable to legitimate users.",
        "why_dangerous":       "The target service becomes completely unavailable, causing downtime, revenue loss, and reputational damage.",
        "what_attacker_wants": "To disrupt service availability — could be extortion, competitive sabotage, or a distraction for another simultaneous attack.",
        "recommended_action":  "1. Enable rate limiting on your load balancer/WAF immediately. 2. Contact your ISP to null-route the attacking IPs upstream. 3. Activate DDoS mitigation service (Cloudflare, AWS Shield).",
        "severity_explanation":"CRITICAL — active service disruption is occurring right now.",
    },
    "ARP_SPOOFING": {
        "what_is_it":          "ARP spoofing is when an attacker sends fake ARP (Address Resolution Protocol) replies to associate their MAC address with a legitimate IP, intercepting network traffic.",
        "why_dangerous":       "This enables a Man-in-the-Middle (MitM) attack — all traffic between victims can be intercepted, read, or modified.",
        "what_attacker_wants": "To intercept sensitive communications such as credentials, session tokens, or financial data passing through the network.",
        "recommended_action":  "1. Enable Dynamic ARP Inspection (DAI) on your switches. 2. Use static ARP entries for critical hosts. 3. Use encrypted protocols (HTTPS/TLS) to protect data even if intercepted.",
        "severity_explanation":"HIGH — active traffic interception may be occurring.",
    },
    "DNS_TUNNELING": {
        "what_is_it":          "DNS tunneling encodes non-DNS data (commands, stolen files) inside DNS query strings to bypass firewalls that only block direct connections.",
        "why_dangerous":       "Attackers use this to exfiltrate data or receive C2 commands through your DNS infrastructure, bypassing most security controls.",
        "what_attacker_wants": "To secretly communicate with malware inside your network or exfiltrate stolen data without triggering firewall blocks.",
        "recommended_action":  "1. Block the suspicious DNS queries at your DNS server/firewall. 2. Enable DNS inspection in your firewall. 3. Investigate the source host for malware infection.",
        "severity_explanation":"HIGH — indicates possible active malware C2 communication or data exfiltration.",
    },
    "DEAUTH_ATTACK": {
        "what_is_it":          "A Wi-Fi deauthentication attack sends forged 802.11 deauth frames to disconnect clients from a wireless access point.",
        "why_dangerous":       "Disconnected clients may connect to a rogue AP set up by the attacker (evil twin), enabling credential theft.",
        "what_attacker_wants": "To force clients to reconnect through a malicious access point to capture WPA handshakes or steal credentials.",
        "recommended_action":  "1. Enable 802.11w (Management Frame Protection) on your AP. 2. Monitor for rogue APs. 3. Warn users not to reconnect to unfamiliar networks.",
        "severity_explanation":"HIGH — active wireless network disruption and possible evil-twin setup.",
    },
}


def get_template_explanation(threat_type: str) -> dict:
    return TEMPLATES.get(threat_type, {
        "what_is_it":          f"A {threat_type.replace('_', ' ').lower()} attack was detected on your network.",
        "why_dangerous":       "This type of activity indicates malicious intent and may compromise your network security.",
        "what_attacker_wants": "Unauthorized access, data theft, or service disruption.",
        "recommended_action":  "1. Block the source IP. 2. Review system logs. 3. Consult a security professional.",
        "severity_explanation":"Flagged as suspicious based on anomalous traffic patterns.",
    })


# ── Main explainer logic ──────────────────────────────────────────────────────

def explain_alert(alert: dict) -> dict:
    threat_type = alert["threat_type"]
    cache_key   = f"{threat_type}:{alert['severity']}"

    if cache_key in _explanation_cache:
        log.debug(f"Cache hit for {cache_key}")
        return _explanation_cache[cache_key]

    explanation = None

    if AI_PROVIDER == "openai" and OPENAI_KEY:
        try:
            log.info(f"Calling OpenAI for {threat_type}…")
            explanation = call_openai(build_prompt(alert))
        except Exception as e:
            log.warning(f"OpenAI call failed: {e} — using template")

    elif AI_PROVIDER == "anthropic" and ANTHROPIC_KEY:
        try:
            log.info(f"Calling Anthropic for {threat_type}…")
            explanation = call_anthropic(build_prompt(alert))
        except Exception as e:
            log.warning(f"Anthropic call failed: {e} — using template")

    if explanation is None:
        log.info(f"Using template explanation for {threat_type}")
        explanation = get_template_explanation(threat_type)

    _explanation_cache[cache_key] = explanation
    return explanation


# ── Kafka wiring ──────────────────────────────────────────────────────────────

def make_consumer():
    from kafka import KafkaConsumer
    for attempt in range(10):
        try:
            c = KafkaConsumer(
                IN_TOPIC,
                bootstrap_servers=KAFKA_BOOTSTRAP,
                value_deserializer=lambda v: json.loads(v.decode("utf-8")),
                group_id="ai-explanation-service",
                auto_offset_reset="latest",
            )
            log.info("Kafka consumer connected ✓")
            return c
        except Exception as e:
            log.warning(f"Kafka not ready ({attempt+1}/10): {e}")
            time.sleep(5)
    raise RuntimeError("Kafka unavailable")


def make_producer():
    from kafka import KafkaProducer
    for attempt in range(10):
        try:
            p = KafkaProducer(
                bootstrap_servers=KAFKA_BOOTSTRAP,
                value_serializer=lambda v: json.dumps(v).encode("utf-8"),
                acks="all",
            )
            log.info("Kafka producer connected ✓")
            return p
        except Exception as e:
            log.warning(f"Kafka producer not ready ({attempt+1}/10): {e}")
            time.sleep(5)
    raise RuntimeError("Kafka unavailable")


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    log.info(f"AI Service starting — provider: {AI_PROVIDER}")
    consumer = make_consumer()
    producer = make_producer()

    for msg in consumer:
        try:
            alert = msg.value
            if alert.get("severity") not in EXPLAIN_SEVERITIES:
                continue

            explanation = explain_alert(alert)
            enriched = {**alert, "ai_explanation": explanation}
            producer.send(OUT_TOPIC, enriched)
            log.info(f"Explained: {alert['threat_type']} ({alert['severity']})")

        except Exception as e:
            log.error(f"Explanation error: {e}", exc_info=True)
