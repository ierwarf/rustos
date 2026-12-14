#!/usr/bin/env python3
"""Host-side UDP datagram source for apps/dlbench (QUIC-shaped downloads).

Listens on 127.0.0.1:<port> (guest reaches it as 10.0.2.2). A request is the
text `UDP <pps> <count>`; the reply is <count> datagrams of 1252 bytes whose
first four bytes are a big-endian sequence number, paced at <pps> packets per
second (0 = as fast as the host can send)."""
import socket, struct, sys, time

port = int(sys.argv[1]) if len(sys.argv) > 1 else 18768
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", port))
print(f"udp-server: listening on 127.0.0.1:{port}", flush=True)
pad = bytes(1248)
while True:
    data, peer = sock.recvfrom(256)
    parts = data.decode(errors="replace").split()
    if len(parts) != 3 or parts[0] != "UDP":
        continue
    pps, count = int(parts[1]), int(parts[2])
    start = time.perf_counter()
    for seq in range(count):
        sock.sendto(struct.pack(">I", seq) + pad, peer)
        if pps and seq % 10 == 9:
            ahead = start + (seq + 1) / pps - time.perf_counter()
            if ahead > 0:
                time.sleep(ahead)
