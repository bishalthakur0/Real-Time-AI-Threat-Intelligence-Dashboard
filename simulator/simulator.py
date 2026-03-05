"""
Real-Time AI Threat Intelligence Dashboard
==========================================
Attack Simulator — simulator.py

Publishes realistic attack traffic directly to Kafka
for demo purposes. Use this to trigger alerts during
interviews, demos, or README recordings.

Usage:
  python simulator.py --attack port_scan
  python simulator.py --attack ssh_brute_force
  python simulator.py --attack ddos
  python simulator.py --attack arp_spoof
  python simulator.py --attack dns_tunnel
  python simulator.py --attack deauth
  python simulator.py --attack all         # run all attacks sequentially
  python simulator.py --attack random      # loop random attacks forever
"""

import argparse
import json
import random
import time
import sys
from datetime import datetime, timezone

KAFKA_BOOTSTRAP = "localhost:9092"
TOPIC           = "raw-packets"


def ts():
    return datetime.now(timezone.utc).isoformat()


def pkt(src, dst, sport, dport, proto, size, flags=None, payload=""):
    return {
        "timestamp": ts(), "src_ip": src, "dst_ip": dst,
        "src_port": sport, "dst_port": dport, "protocol": proto,
        "size": size, "flags": flags or [], "payload": payload,
    }


def get_producer():
    from kafka import KafkaProducer
    return KafkaProducer(
        bootstrap_servers=KAFKA_BOOTSTRAP,
        value_serializer=lambda v: json.dumps(v).encode("utf-8"),
    )


# ── Attack functions ──────────────────────────────────────────────────────────

def run_port_scan(producer, verbose=True):
    print("🔍 Running PORT SCAN simulation…")
    attacker = f"45.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"
    victim   = "192.168.1.100"
    ports    = random.sample(range(1, 1025), 80)
    for port in ports:
        producer.send(TOPIC, pkt(attacker, victim,
                                  random.randint(40000,60000), port,
                                  "TCP", 60, ["SYN"]))
        if verbose: print(f"  SYN → {victim}:{port}", end="\r")
        time.sleep(0.03)
    print(f"\n  ✓ Port scan complete — {len(ports)} ports probed from {attacker}")


def run_ssh_brute_force(producer, verbose=True):
    print("🔨 Running SSH BRUTE FORCE simulation…")
    attacker = f"185.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"
    victim   = "192.168.1.50"
    for i in range(20):
        producer.send(TOPIC, pkt(attacker, victim,
                                  random.randint(40000,60000), 22,
                                  "TCP", 100, ["SYN"],
                                  "SSH-2.0-OpenSSH_8.4p1"))
        if verbose: print(f"  Attempt {i+1}/20", end="\r")
        time.sleep(0.4)
    print(f"\n  ✓ Brute force complete — 20 attempts from {attacker}")


def run_ddos(producer, verbose=True):
    print("🌊 Running DDoS FLOOD simulation (600 packets)…")
    victim = "192.168.1.1"
    for i in range(600):
        src = f"{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"
        producer.send(TOPIC, pkt(src, victim,
                                  random.randint(1024,65535), 80,
                                  "UDP", random.randint(512,1500)))
        if verbose and i % 50 == 0: print(f"  Sent {i+1}/600 packets", end="\r")
        time.sleep(0.003)
    print(f"\n  ✓ DDoS flood complete")


def run_arp_spoof(producer, verbose=True):
    print("🎭 Running ARP SPOOFING simulation…")
    attacker = "192.168.1.99"
    for i in range(12):
        producer.send(TOPIC, pkt(attacker, "192.168.1.1",
                                  0, 0, "ARP", 42, [],
                                  "ARP Reply: 192.168.1.1 is at de:ad:be:ef:00:01"))
        if verbose: print(f"  ARP Reply {i+1}/12 sent", end="\r")
        time.sleep(0.6)
    print(f"\n  ✓ ARP spoofing complete from {attacker}")


def run_dns_tunnel(producer, verbose=True):
    print("🕳️  Running DNS TUNNELING simulation…")
    attacker = f"203.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"
    for i in range(10):
        encoded = "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=58))
        query   = f"{encoded}.exfil-c2-server.xyz"
        producer.send(TOPIC, pkt(attacker, "8.8.8.8",
                                  random.randint(1024,65535), 53,
                                  "UDP", len(query)+12, [], query))
        if verbose: print(f"  DNS query {i+1}/10: {query[:40]}…", end="\r")
        time.sleep(1.2)
    print(f"\n  ✓ DNS tunneling complete")


def run_deauth(producer, verbose=True):
    print("📡 Running DEAUTH ATTACK simulation…")
    attacker = "de:ad:be:ef:00:01"
    ap       = "192.168.1.1"
    for i in range(15):
        producer.send(TOPIC, pkt("192.168.1.99", ap,
                                  0, 0, "ICMP", 26, [],
                                  f"802.11 Deauthentication frame from {attacker}"))
        if verbose: print(f"  Deauth frame {i+1}/15", end="\r")
        time.sleep(0.25)
    print(f"\n  ✓ Deauth attack complete")


ATTACKS = {
    "port_scan":       run_port_scan,
    "ssh_brute_force": run_ssh_brute_force,
    "ddos":            run_ddos,
    "arp_spoof":       run_arp_spoof,
    "dns_tunnel":      run_dns_tunnel,
    "deauth":          run_deauth,
}

# ── CLI ───────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Attack Traffic Simulator")
    parser.add_argument("--attack", default="port_scan",
                        choices=list(ATTACKS.keys()) + ["all", "random"],
                        help="Attack type to simulate")
    parser.add_argument("--kafka", default=KAFKA_BOOTSTRAP,
                        help="Kafka bootstrap servers")
    args = parser.parse_args()
    KAFKA_BOOTSTRAP = args.kafka

    print(f"\n{'='*55}")
    print(f"  AI Threat Intelligence Dashboard — Attack Simulator")
    print(f"  Kafka: {KAFKA_BOOTSTRAP}")
    print(f"{'='*55}\n")

    try:
        producer = get_producer()
    except Exception as e:
        print(f"❌  Cannot connect to Kafka at {KAFKA_BOOTSTRAP}: {e}")
        sys.exit(1)

    if args.attack == "all":
        for name, fn in ATTACKS.items():
            fn(producer)
            print()
            time.sleep(2)
    elif args.attack == "random":
        print("Looping random attacks forever (Ctrl+C to stop)…\n")
        while True:
            name, fn = random.choice(list(ATTACKS.items()))
            fn(producer, verbose=False)
            wait = random.randint(8, 20)
            print(f"  Next attack in {wait}s…")
            time.sleep(wait)
    else:
        ATTACKS[args.attack](producer)

    print("\n✅  Done! Check your dashboard for alerts.")
