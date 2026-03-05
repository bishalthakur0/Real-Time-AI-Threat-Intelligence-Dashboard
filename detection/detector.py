"""
Real-Time AI Threat Intelligence Dashboard
==========================================
Threat Detection Engine — detector.py

Consumes raw-packets from Kafka, applies stateful sliding-window
detection rules, and publishes threats to Kafka: threat-alerts
"""

import os
import json
import time
import uuid
import logging
from datetime import datetime, timezone
from collections import defaultdict, deque

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [DETECTION] %(levelname)s %(message)s"
)
log = logging.getLogger(__name__)

KAFKA_BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
IN_TOPIC        = "raw-packets"
OUT_TOPIC       = "threat-alerts"

# ── Detection thresholds (tunable via env) ────────────────────────────────────
PORT_SCAN_PORTS      = int(os.getenv("PORT_SCAN_PORTS",      "15"))   # unique ports in window
PORT_SCAN_WINDOW     = int(os.getenv("PORT_SCAN_WINDOW",     "5"))    # seconds
BRUTE_FORCE_ATTEMPTS = int(os.getenv("BRUTE_FORCE_ATTEMPTS", "6"))    # SSH attempts
BRUTE_FORCE_WINDOW   = int(os.getenv("BRUTE_FORCE_WINDOW",   "30"))   # seconds
DDOS_PKT_THRESHOLD   = int(os.getenv("DDOS_PKT_THRESHOLD",   "300"))  # pkts/sec
DDOS_WINDOW          = int(os.getenv("DDOS_WINDOW",          "2"))    # seconds
DNS_TUNNEL_LEN       = int(os.getenv("DNS_TUNNEL_LEN",       "45"))   # subdomain length
ARP_REPLY_THRESHOLD  = int(os.getenv("ARP_REPLY_THRESHOLD",  "5"))    # replies in window
ARP_WINDOW           = int(os.getenv("ARP_WINDOW",           "10"))   # seconds

WHITELIST_IPS = set(os.getenv("WHITELIST_IPS", "").split(",")) - {""}


def now_ts():
    return time.monotonic()


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def make_alert(threat_type, severity, src_ip, dst_ip,
               description, evidence, confidence):
    return {
        "threat_id":   str(uuid.uuid4()),
        "timestamp":   utc_now(),
        "threat_type": threat_type,
        "severity":    severity,          # LOW | MEDIUM | HIGH | CRITICAL
        "src_ip":      src_ip,
        "dst_ip":      dst_ip,
        "description": description,
        "evidence":    evidence,
        "confidence":  confidence,        # 0.0 – 1.0
        "ai_explanation": None,           # filled by ai-service
    }


# ── Individual detection rules ────────────────────────────────────────────────

class PortScanDetector:
    """
    Detects port scans: single source IP hitting many distinct
    destination ports on one target within a short window.
    """
    def __init__(self):
        # {(src_ip, dst_ip): deque of (timestamp, dst_port)}
        self._state = defaultdict(deque)

    def process(self, pkt):
        if pkt["protocol"] != "TCP" or "SYN" not in pkt.get("flags", []):
            return None
        src = pkt["src_ip"]
        dst = pkt["dst_ip"]
        if src in WHITELIST_IPS:
            return None

        key = (src, dst)
        q   = self._state[key]
        t   = now_ts()
        q.append((t, pkt["dst_port"]))

        # evict old entries
        cutoff = t - PORT_SCAN_WINDOW
        while q and q[0][0] < cutoff:
            q.popleft()

        unique_ports = len({p for _, p in q})
        if unique_ports >= PORT_SCAN_PORTS:
            q.clear()   # reset so we don't spam alerts
            return make_alert(
                threat_type  = "PORT_SCAN",
                severity     = "HIGH",
                src_ip       = src,
                dst_ip       = dst,
                description  = (f"Port scan detected: {src} probed "
                                f"{unique_ports} ports on {dst} "
                                f"within {PORT_SCAN_WINDOW}s"),
                evidence     = {"unique_ports": unique_ports,
                                "window_secs": PORT_SCAN_WINDOW},
                confidence   = min(0.99, unique_ports / 50),
            )
        return None


class SSHBruteForceDetector:
    """Detects repeated SSH connection attempts from same source."""
    def __init__(self):
        self._state = defaultdict(deque)

    def process(self, pkt):
        if pkt["protocol"] != "TCP" or pkt.get("dst_port") != 22:
            return None
        if "SYN" not in pkt.get("flags", []):
            return None
        src = pkt["src_ip"]
        dst = pkt["dst_ip"]
        if src in WHITELIST_IPS:
            return None

        q = self._state[(src, dst)]
        t = now_ts()
        q.append(t)

        cutoff = t - BRUTE_FORCE_WINDOW
        while q and q[0] < cutoff:
            q.popleft()

        count = len(q)
        if count >= BRUTE_FORCE_ATTEMPTS:
            q.clear()
            return make_alert(
                threat_type  = "SSH_BRUTE_FORCE",
                severity     = "CRITICAL",
                src_ip       = src,
                dst_ip       = dst,
                description  = (f"SSH brute force: {src} made {count} "
                                f"connection attempts to {dst}:22 "
                                f"in {BRUTE_FORCE_WINDOW}s"),
                evidence     = {"attempts": count,
                                "window_secs": BRUTE_FORCE_WINDOW,
                                "target_port": 22},
                confidence   = min(0.98, count / 20),
            )
        return None


class DDoSDetector:
    """Detects volumetric DDoS flood: very high packet rate to single target."""
    def __init__(self):
        self._state = defaultdict(deque)

    def process(self, pkt):
        dst = pkt["dst_ip"]
        t   = now_ts()
        q   = self._state[dst]
        q.append(t)

        cutoff = t - DDOS_WINDOW
        while q and q[0] < cutoff:
            q.popleft()

        count = len(q)
        if count >= DDOS_PKT_THRESHOLD:
            q.clear()
            return make_alert(
                threat_type  = "DDOS_FLOOD",
                severity     = "CRITICAL",
                src_ip       = pkt["src_ip"],
                dst_ip       = dst,
                description  = (f"DDoS flood detected: {count} packets "
                                f"to {dst} in {DDOS_WINDOW}s "
                                f"({count // DDOS_WINDOW} pkts/sec)"),
                evidence     = {"packet_count": count,
                                "window_secs": DDOS_WINDOW,
                                "rate_pps": count // DDOS_WINDOW},
                confidence   = min(0.97, count / 1000),
            )
        return None


class ARPSpoofDetector:
    """Detects ARP spoofing: multiple ARP replies claiming same IP."""
    def __init__(self):
        # {ip: set of MAC addresses seen}
        self._ip_to_macs = defaultdict(set)
        self._timestamps  = defaultdict(deque)

    def process(self, pkt):
        if pkt["protocol"] != "ARP":
            return None
        payload = pkt.get("payload", "")
        if "Reply" not in payload:
            return None

        src = pkt["src_ip"]
        t   = now_ts()
        q   = self._timestamps[src]
        q.append(t)

        cutoff = t - ARP_WINDOW
        while q and q[0] < cutoff:
            q.popleft()

        count = len(q)
        if count >= ARP_REPLY_THRESHOLD:
            q.clear()
            return make_alert(
                threat_type  = "ARP_SPOOFING",
                severity     = "HIGH",
                src_ip       = src,
                dst_ip       = pkt["dst_ip"],
                description  = (f"ARP spoofing detected: {src} sent "
                                f"{count} ARP replies in {ARP_WINDOW}s — "
                                "possible man-in-the-middle attack"),
                evidence     = {"arp_replies": count,
                                "window_secs": ARP_WINDOW,
                                "payload_sample": payload[:80]},
                confidence   = 0.88,
            )
        return None


class DNSTunnelingDetector:
    """Detects DNS tunneling via abnormally long DNS query names."""
    def __init__(self):
        self._alerts_sent = defaultdict(float)

    def process(self, pkt):
        if pkt["protocol"] != "UDP" or pkt.get("dst_port") != 53:
            return None
        payload = pkt.get("payload", "")
        if not payload:
            return None

        # longest label between dots
        max_label = max((len(p) for p in payload.split(".")), default=0)
        total_len  = len(payload)

        if max_label >= DNS_TUNNEL_LEN or total_len >= 80:
            src = pkt["src_ip"]
            # rate-limit: 1 alert per IP per 30s
            if now_ts() - self._alerts_sent[src] < 30:
                return None
            self._alerts_sent[src] = now_ts()

            return make_alert(
                threat_type  = "DNS_TUNNELING",
                severity     = "HIGH",
                src_ip       = src,
                dst_ip       = pkt["dst_ip"],
                description  = (f"DNS tunneling suspected: query label "
                                f"length={max_label}, total={total_len} chars — "
                                "abnormally long DNS name may carry encoded data"),
                evidence     = {"max_label_len": max_label,
                                "total_query_len": total_len,
                                "payload_sample": payload[:100]},
                confidence   = min(0.92, max_label / 80),
            )
        return None


class DeauthAttackDetector:
    """Detects 802.11 deauthentication floods."""
    def __init__(self):
        self._state = defaultdict(deque)

    def process(self, pkt):
        payload = pkt.get("payload", "").lower()
        if "deauth" not in payload and "deauthentication" not in payload:
            return None

        src = pkt["src_ip"]
        t   = now_ts()
        q   = self._state[src]
        q.append(t)

        cutoff = t - 5
        while q and q[0] < cutoff:
            q.popleft()

        count = len(q)
        if count >= 8:
            q.clear()
            return make_alert(
                threat_type  = "DEAUTH_ATTACK",
                severity     = "HIGH",
                src_ip       = src,
                dst_ip       = pkt["dst_ip"],
                description  = (f"Wi-Fi deauth attack: {src} sent {count} "
                                "deauthentication frames in 5s — "
                                "clients may be disconnected from network"),
                evidence     = {"deauth_frames": count, "window_secs": 5},
                confidence   = 0.90,
            )
        return None


# ── Detection pipeline ────────────────────────────────────────────────────────

class DetectionPipeline:
    def __init__(self):
        self.rules = [
            PortScanDetector(),
            SSHBruteForceDetector(),
            DDoSDetector(),
            ARPSpoofDetector(),
            DNSTunnelingDetector(),
            DeauthAttackDetector(),
        ]

    def process(self, pkt: dict):
        alerts = []
        for rule in self.rules:
            try:
                alert = rule.process(pkt)
                if alert:
                    alerts.append(alert)
            except Exception as e:
                log.error(f"Rule {rule.__class__.__name__} error: {e}")
        return alerts


# ── Kafka wiring ──────────────────────────────────────────────────────────────

def make_consumer():
    from kafka import KafkaConsumer
    for attempt in range(10):
        try:
            c = KafkaConsumer(
                IN_TOPIC,
                bootstrap_servers=KAFKA_BOOTSTRAP,
                value_deserializer=lambda v: json.loads(v.decode("utf-8")),
                group_id="detection-engine",
                auto_offset_reset="latest",
                enable_auto_commit=True,
            )
            log.info("Kafka consumer connected ✓")
            return c
        except Exception as e:
            log.warning(f"Kafka not ready (attempt {attempt+1}/10): {e}")
            time.sleep(5)
    raise RuntimeError("Could not connect to Kafka")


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
            log.warning(f"Kafka producer not ready (attempt {attempt+1}/10): {e}")
            time.sleep(5)
    raise RuntimeError("Could not connect to Kafka")


# ── Main ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    consumer  = make_consumer()
    producer  = make_producer()
    pipeline  = DetectionPipeline()
    pkt_count = 0
    alt_count = 0

    log.info("Detection engine running — consuming raw-packets…")

    for msg in consumer:
        try:
            pkt       = msg.value
            pkt_count += 1
            alerts    = pipeline.process(pkt)

            for alert in alerts:
                producer.send(OUT_TOPIC, alert)
                alt_count += 1
                log.info(
                    f"🚨 {alert['severity']:8s} | {alert['threat_type']:20s} | "
                    f"src={alert['src_ip']} → dst={alert['dst_ip']} | "
                    f"conf={alert['confidence']:.2f}"
                )

            if pkt_count % 5000 == 0:
                log.info(f"Stats — packets: {pkt_count:,}  alerts: {alt_count:,}")

        except Exception as e:
            log.error(f"Processing error: {e}", exc_info=True)
