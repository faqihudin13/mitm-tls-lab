#!/usr/bin/env python3
"""
tcp_tap.py -- relay TCP buta: meneruskan byte apa adanya, tanpa menerminasi TLS.

Tujuannya untuk kontras dengan mitm_proxy.py:
  * tcp_tap.py   -> penyadap PASIF. Tidak punya kunci, jadi yang terlihat hanya
                    ciphertext (byte acak).
  * mitm_proxy.py-> orang DI TENGAH. Menjadi endpoint TLS di kedua sisi, jadi
                    punya kunci kedua sesi dan wajib mendekripsi untuk meneruskan.

Pakai:
  python3 tcp_tap.py --listen 127.0.0.1:9443 --target 192.168.1.14:443
  curl -k https://127.0.0.1:9443/
"""
import argparse
import socket
import sys
import threading

DUMP_BYTES = 96
counts = {"c2s": 0, "s2c": 0}
printed = {"c2s": False, "s2c": False}
# jejak plaintext yang dicari di byte mentah di atas kabel
MARKERS = [b"GET ", b"HTTP/1.1", b"proto", b"Cookie", b"Host:"]
found = {"c2s": set(), "s2c": set()}
streams = {"c2s": b"", "s2c": b""}


def _scan(tag, data):
    streams[tag] += data
    for m in MARKERS:
        if m in data or m in streams[tag]:
            found[tag].add(m.decode())


def hexdump(data):
    out = []
    for i in range(0, min(len(data), DUMP_BYTES), 16):
        chunk = data[i:i + 16]
        hexs = " ".join(f"{b:02x}" for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append(f"    {i:04x}  {hexs:<47}  {text}")
    return "\n".join(out)


def pipe(src, dst, tag):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            counts[tag] += len(data)
            _scan(tag, data)
            if not printed[tag] and data:
                printed[tag] = True
                print(f"\n[{tag}] potongan pertama {min(len(data), DUMP_BYTES)} "
                      f"byte di atas kabel:")
                print(hexdump(data), flush=True)
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(c, args):
    s = socket.create_connection((args.target_host, args.target_port))
    t = threading.Thread(target=pipe, args=(c, s, "c2s"), daemon=True)
    t.start()
    pipe(s, c, "s2c")
    t.join(timeout=2)
    c.close()
    s.close()
    print(f"[*] total byte lewat relay: klien->server {counts['c2s']}, "
          f"server->klien {counts['s2c']}")
    for tag in ("c2s", "s2c"):
        hits = sorted(found[tag])
        print(f"[*] jejak plaintext di arah {tag}: "
              f"{', '.join(hits) if hits else 'TIDAK ADA (semua terenkripsi)'}")


def main():
    ap = argparse.ArgumentParser(description="Relay TCP pasif (tanpa TLS)")
    ap.add_argument("--listen", default="127.0.0.1:9443")
    ap.add_argument("--target", default="192.168.1.14:443")
    args = ap.parse_args()
    th, _, tp = args.target.partition(":")
    args.target_host, args.target_port = th, int(tp or 443)
    lh, _, lp = args.listen.partition(":")

    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((lh, int(lp or 9443)))
    srv.listen(8)
    print(f"[*] relay pasif {args.listen} -> {args.target} "
          f"(byte diteruskan apa adanya, tidak didekripsi)")
    try:
        while True:
            c, _ = srv.accept()
            threading.Thread(target=handle, args=(c, args), daemon=True).start()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
