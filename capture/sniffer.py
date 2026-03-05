"""
Real-Time AI Threat Intelligence Dashboard
==========================================
Packet Capture Engine — sniffer.py

Captures live network packets using Scapy and publishes
structured JSON metadata to Kafka topic: raw-packets

Supports two modes:
  DEMO_MODE=true  → generates simulated traffic (no root needed)
  DEMO_MODE=false → live capture via Scapy (requires root/NET_RAW)
"""

import os
import json
import time
import random
import threading
import logging
from datetime import datetime, timezone

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [CAPTURE] %(levelname)s %(message)s"
)
log = logging.getLogger(__name__)

KAFKA_BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
INTERFACE       = os.getenv("CAPTURE_INTERFACE", "eth0")
DEMO_MODE       = os.getenv("DEMO_MODE", "true").lower() == "true"
TOPIC           = "raw-packets"

# ── Kafka producer ────────────────────────────────────────────────────────────
def make_producer():
    from kafka import KafkaProducer
    for attempt in range(10):
        try:
            p = KafkaProducer(
                bootstrap_servers=KAFKA_BOOTSTRAP,
                value_serializer=lambda v: json.dumps(v).encode("utf-8"),
                acks="all",
                retries=3,
            )
            log.info("Kafka producer connected ✓")
            return p
        except Exception as e:
            log.warning(f"Kafka not ready (attempt {attempt+1}/10): {e}")
            time.sleep(5)
    raise RuntimeError("Could not connect to Kafka after 10 attempts")


# ── Packet model ──────────────────────────────────────────────────────────────
def build_packet(src_ip, dst_ip, src_port, dst_port,
                 protocol, size, flags=None, payload=""):
    return {
        "timestamp":  datetime.now(timezone.utc).isoformat(),
        "src_ip":     src_ip,
        "dst_ip":     dst_ip,
        "src_port":   src_port,
        "dst_port":   dst_port,
        "protocol":   protocol,       # TCP / UDP / ICMP / ARP
        "size":       size,
        "flags":      flags or [],    # SYN, ACK, RST, FIN, PSH
        "payload":    payload[:200],  # first 200 chars only
    }


# ── DEMO MODE: traffic simulator ──────────────────────────────────────────────
KNOWN_IPS    = ["192.168.1.1", "192.168.1.10", "192.168.1.20",
                "10.0.0.1", "10.0.0.5", "172.16.0.1"]
EXTERNAL_IPS = ["45.33.32.156", "198.51.100.1", "203.0.113.5",
                "185.220.101.1", "91.108.4.1", "104.21.16.1"]
ALL_IPS      = KNOWN_IPS + EXTERNAL_IPS

ATTACK_SCENARIOS = [
    "port_scan",
    "ssh_brute_force",
    "ddos_flood",
    "arp_spoof",
    "dns_tunnel",
    "normal",
    "normal",
    "normal",   # weighted toward normal traffic
]


class TrafficSimulator:
    """Generates realistic-looking network traffic including attack patterns."""

    def __init__(self, producer):
        self.producer   = producer
        self.running    = True
        self._pkt_count = 0
        self._threads   = []

    def start(self):
        log.info("Starting DEMO traffic simulator…")
        threads = [
            threading.Thread(target=self._normal_traffic,   daemon=True),
            threading.Thread(target=self._attack_injector,  daemon=True),
            threading.Thread(target=self._stats_reporter,   daemon=True),
        ]
        for t in threads:
            t.start()
        self._threads = threads
        for t in threads:
            t.join()

    def _publish(self, pkt):
        self.producer.send(TOPIC, pkt)
        self._pkt_count += 1

    # ── continuous normal traffic ─────────────────────────────────────────────
    def _normal_traffic(self):
        while self.running:
            src = random.choice(KNOWN_IPS)
            dst = random.choice(ALL_IPS)
            proto = random.choices(
                ["TCP", "UDP", "ICMP"],
                weights=[60, 30, 10]
            )[0]

            if proto == "TCP":
                pkt = build_packet(
                    src, dst,
                    random.randint(1024, 65535),
                    random.choice([80, 443, 8080, 3306, 5432, 22]),
                    "TCP",
                    random.randint(64, 1500),
                    flags=random.choice([["SYN"], ["SYN", "ACK"], ["ACK"], ["FIN", "ACK"]]),
                )
            elif proto == "UDP":
                pkt = build_packet(
                    src, dst,
                    random.randint(1024, 65535),
                    random.choice([53, 67, 123, 161]),
                    "UDP",
                    random.randint(28, 512),
                )
            else:
                pkt = build_packet(src, dst, 0, 0, "ICMP",
                                   random.randint(28, 64))

            self._publish(pkt)
            time.sleep(random.uniform(0.01, 0.1))

    # ── periodic attack injection ─────────────────────────────────────────────
    def _attack_injector(self):
        time.sleep(8)   # let normal traffic establish first
        while self.running:
            scenario = random.choice(ATTACK_SCENARIOS)
            log.info(f"Injecting attack scenario: {scenario}")
            getattr(self, f"_scenario_{scenario}")()
            time.sleep(random.uniform(15, 30))

    def _scenario_port_scan(self):
        attacker = random.choice(EXTERNAL_IPS)
        victim   = random.choice(KNOWN_IPS)
        for port in random.sample(range(1, 1024), 80):
            pkt = build_packet(attacker, victim,
                               random.randint(40000, 60000), port,
                               "TCP", 60, flags=["SYN"])
            self._publish(pkt)
            time.sleep(0.02)

    def _scenario_ssh_brute_force(self):
        attacker = random.choice(EXTERNAL_IPS)
        victim   = random.choice(KNOWN_IPS)
        for _ in range(25):
            pkt = build_packet(attacker, victim,
                               random.randint(40000, 60000), 22,
                               "TCP", 120, flags=["SYN"],
                               payload="SSH-2.0-OpenSSH_8.4p1")
            self._publish(pkt)
            time.sleep(0.3)

    def _scenario_ddos_flood(self):
        victim = random.choice(KNOWN_IPS)
        for _ in range(600):
            src = f"{random.randint(1,254)}.{random.randint(1,254)}." \
                  f"{random.randint(1,254)}.{random.randint(1,254)}"
            pkt = build_packet(src, victim,
                               random.randint(1024, 65535), 80,
                               "UDP", random.randint(512, 1500))
            self._publish(pkt)
            time.sleep(0.002)

    def _scenario_arp_spoof(self):
        attacker = random.choice(EXTERNAL_IPS)
        victim   = random.choice(KNOWN_IPS)
        gateway  = "192.168.1.1"
        for _ in range(10):
            pkt = build_packet(attacker, victim,
                               0, 0, "ARP", 42,
                               payload=f"ARP Reply: {gateway} is at aa:bb:cc:dd:ee:ff")
            self._publish(pkt)
            time.sleep(0.5)

    def _scenario_dns_tunnel(self):
        attacker = random.choice(EXTERNAL_IPS)
        dns_srv  = "8.8.8.8"
        for _ in range(8):
            subdomain = "".join(random.choices(
                "abcdefghijklmnopqrstuvwxyz0123456789", k=60))
            pkt = build_packet(attacker, dns_srv,
                               random.randint(1024, 65535), 53,
                               "UDP", 120,
                               payload=f"{subdomain}.evil-c2-server.com")
            self._publish(pkt)
            time.sleep(1)

    def _scenario_normal(self):
        pass  # already covered by _normal_traffic

    def _stats_reporter(self):
        while self.running:
            time.sleep(10)
            log.info(f"Packets published so far: {self._pkt_count:,}")


# ── LIVE MODE: Scapy capture ──────────────────────────────────────────────────
def live_capture(producer):
    from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, Raw

    def process_packet(pkt):
        try:
            if IP not in pkt:
                return

            src_ip  = pkt[IP].src
            dst_ip  = pkt[IP].dst
            size    = len(pkt)
            flags   = []
            payload = ""

            if TCP in pkt:
                proto    = "TCP"
                src_port = pkt[TCP].sport
                dst_port = pkt[TCP].dport
                f        = pkt[TCP].flags
                if f & 0x02: flags.append("SYN")
                if f & 0x10: flags.append("ACK")
                if f & 0x01: flags.append("FIN")
                if f & 0x04: flags.append("RST")
                if f & 0x08: flags.append("PSH")
                if Raw in pkt:
                    payload = pkt[Raw].load.decode("utf-8", errors="replace")

            elif UDP in pkt:
                proto    = "UDP"
                src_port = pkt[UDP].sport
                dst_port = pkt[UDP].dport

            elif ICMP in pkt:
                proto = "ICMP"
                src_port = dst_port = 0

            elif ARP in pkt:
                proto = "ARP"
                src_port = dst_port = 0
                payload  = f"ARP op={pkt[ARP].op} target={pkt[ARP].pdst}"

            else:
                return

            p = build_packet(src_ip, dst_ip, src_port, dst_port,
                             proto, size, flags, payload)
            producer.send(TOPIC, p)

        except Exception as e:
            log.error(f"Packet parse error: {e}")

    log.info(f"Live capture on interface: {INTERFACE}")
    sniff(iface=INTERFACE, prn=process_packet, store=False)


# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    producer = make_producer()

    if DEMO_MODE:
        log.info("Running in DEMO mode (no root required)")
        sim = TrafficSimulator(producer)
        sim.start()
    else:
        log.info("Running in LIVE capture mode (root required)")
        live_capture(producer)
