import socket
import time
from app.config import LISTEN_HOST, LISTEN_PORT

TARGET = (LISTEN_HOST, LISTEN_PORT)

ATTACK_VECTORS = {
    "2": "DDoS-SynonymousIP_Flood",
    "3": "DoS-SYN_Flood",
    "4": "Recon-PortScan",
    "5": "Mirai-greeth_flood",
    "6": "Mirai-udpplain",
    "7": "Recon-OSScan",
    "8": "DDoS-TCP_Flood",
    "9": "VulnerabilityScan",
    "10": "DNS_Spoofing",
    "11": "DictionaryBruteForce",
    "12": "SqlInjection",
}


def send_attack(sock, name, count=60, delay=0.005, size=256):
    print(f"\n[!] Injecting {name} ({count} packets)...")
    tag = f"__ATTACK__:{name}".encode("utf-8")
    payload = tag + b"X" * max(0, size - len(tag))
    for _ in range(count):
        sock.sendto(payload, TARGET)
        time.sleep(delay)
    print(f"[OK] {name} complete.")


def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    print("=" * 50)
    print("   SENTINEL-IoT SOFTWARE TRAFFIC SIMULATOR")
    print("=" * 50)
    print("[1] Benign Traffic Stream")
    for key, label in ATTACK_VECTORS.items():
        print(f"[{key}] {label}")
    print("[0] Exit")
    print("=" * 50)

    while True:
        choice = input("\nSelect vector [0-12]: ").strip()
        if choice == "0":
            break
        elif choice == "1":
            print("[*] Sending benign packets... Press Ctrl+C to stop.")
            try:
                while True:
                    sock.sendto(b'{"type":"telemetry","status":"ok"}', TARGET)
                    time.sleep(0.1)
            except KeyboardInterrupt:
                print("\n[OK] Stopped benign stream.")
        elif choice in ATTACK_VECTORS:
            send_attack(sock, ATTACK_VECTORS[choice])
        else:
            print("[!] Enter a number between 0 and 12.")

    sock.close()


if __name__ == "__main__":
    main()
