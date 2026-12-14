#!/usr/bin/env python3
"""Host side of apps/dlbench and a Chrome download source.

Raw mode: the client sends "<bytes>\n" and receives that many bytes.
HTTP mode: GET /<name>?bytes=N answers N bytes as an attachment.
Each transfer prints its size and the server-side send time.
"""
import socketserver, ssl, sys, time

CHUNK = bytes((i * 131 + 7) & 0xFF for i in range(1 << 20))
DEFAULT_HTTP_BYTES = 256 << 20
# Busy page (looping video, as on tetr.io's desktop page) that starts a download after 10 s.
PAGE = """<!doctype html><title>bench</title><body><pre id=o></pre><script>
const lines = []; const out = (m) => { lines.push(m); console.log("BENCH " + m); document.getElementById("o").textContent += m + "\\n"; };
function fib(n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
async function main() {
  let t = performance.now(); fib(32); out("js_fib32_ms=" + (performance.now() - t).toFixed(0));
  t = performance.now(); const a = Array.from({length: 1e6}, (_, i) => (i * 2654435761) % 1000003); a.sort((x, y) => x - y);
  out("js_sort1m_ms=" + (performance.now() - t).toFixed(0));
  t = performance.now(); let h = ""; for (let i = 0; i < 20000; i++) h += "<div class=r><span>" + i + "</span><b>x</b></div>";
  const d = document.createElement("div"); d.innerHTML = h; document.body.appendChild(d); d.getBoundingClientRect();
  out("dom20k_layout_ms=" + (performance.now() - t).toFixed(0)); d.remove();
  t = performance.now(); for (let i = 0; i < 40; i++) { const r = await fetch("/small?i=" + i, {cache: "no-store"}); await r.arrayBuffer(); }
  out("fetch_seq40_ms=" + (performance.now() - t).toFixed(0));
  { const es = performance.getEntriesByType("resource").filter((e) => e.name.includes("/small?i="));
    const avg = (f) => (es.reduce((a, e) => a + f(e), 0) / es.length).toFixed(1);
    out("seq40 phases_ms: stalled=" + avg((e) => e.requestStart - e.startTime - (e.connectEnd - e.connectStart) - (e.domainLookupEnd - e.domainLookupStart))
      + " dns=" + avg((e) => e.domainLookupEnd - e.domainLookupStart) + " connect=" + avg((e) => e.connectEnd - e.connectStart)
      + " ttfb=" + avg((e) => e.responseStart - e.requestStart) + " body=" + avg((e) => e.responseEnd - e.responseStart)
      + " total=" + avg((e) => e.responseEnd - e.startTime) + " n=" + es.length); }
  t = performance.now(); await Promise.all(Array.from({length: 60}, (_, i) => fetch("/small?p=" + i, {cache: "no-store"}).then(r => r.arrayBuffer())));
  out("fetch_par60_ms=" + (performance.now() - t).toFixed(0));
  t = performance.now(); const r = await fetch("/blob?bytes=67108864", {cache: "no-store"}); const buf = await r.arrayBuffer();
  const secs = (performance.now() - t) / 1000; out("fetch_64MiB_MiBps=" + (64 / secs).toFixed(1) + " got=" + buf.byteLength);
  let frames = 0; const t0 = performance.now(); await new Promise((res) => { (function f() { frames++; if (performance.now() - t0 > 4000) res(); else requestAnimationFrame(f); })(); });
  out("raf_fps=" + (frames / 4).toFixed(1));
  out("done"); await fetch("/rep?m=" + encodeURIComponent(lines.join(" ")), {cache: "no-store"});
}
main();
</script>"""


def send_body(sock, total):
    start = time.monotonic()
    sent = 0
    view = memoryview(CHUNK)
    while sent < total:
        n = min(total - sent, len(CHUNK))
        sock.sendall(view[:n])
        sent += n
        if sent % (32 << 20) == 0 and sent < total:
            print(f"dl-server: progress {sent >> 20} MiB t={time.monotonic() - start:.2f}s",
                  flush=True)
    return time.monotonic() - start


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        head = b""
        while b"\n" not in head and len(head) < 8192:
            part = sock.recv(4096)
            if not part:
                return
            head += part
        line = head.split(b"\n", 1)[0].strip().decode("latin1")
        try:
            if line.startswith("GET "):
                while b"\r\n\r\n" not in head:
                    part = sock.recv(4096)
                    if not part:
                        break
                    head += part
                target = line.split()[1]
                if target.startswith("/rep"):
                    from urllib.parse import unquote
                    print("dl-server: REPORT " + unquote(target.split("m=", 1)[1]), flush=True)
                    sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    return
                if target.startswith("/small"):
                    sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    return
                if target.startswith("/blob"):
                    total = int(target.split("bytes=")[1])
                    sock.sendall(("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                                  f"Content-Length: {total}\r\nConnection: close\r\n\r\n").encode())
                    send_body(sock, total)
                    return
                if target.startswith("/page"):
                    page = PAGE.encode()
                    sock.sendall(("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                                  f"Content-Length: {len(page)}\r\nConnection: close\r\n\r\n").encode() + page)
                    print("dl-server: page served", flush=True)
                    return
                total = DEFAULT_HTTP_BYTES
                if "bytes=" in target:
                    total = int(target.split("bytes=")[1].split("&")[0])
                sock.sendall(
                    ("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                     "Content-Disposition: attachment; filename=\"dl.bin\"\r\n"
                     f"Content-Length: {total}\r\nConnection: close\r\n\r\n").encode())
                kind = "http"
            else:
                total = int(line)
                kind = "raw"
            secs = send_body(sock, total)
            print(f"dl-server: {kind} bytes={total} send_s={secs:.3f} "
                  f"MiBps={total / (1 << 20) / secs:.1f}", flush=True)
        except (OSError, ValueError) as error:
            print(f"dl-server: aborted: {error}", flush=True)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class TlsServer(Server):
    """HTTPS mode: `dl-server.py PORT CERT KEY`; the TLS handshake runs per connection."""
    context = None

    def get_request(self):
        sock, addr = super().get_request()
        return self.context.wrap_socket(sock, server_side=True), addr


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18767
    server_class = Server
    if len(sys.argv) == 4:
        server_class = TlsServer
        TlsServer.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        TlsServer.context.load_cert_chain(sys.argv[2], sys.argv[3])
    with server_class(("127.0.0.1", port), Handler) as srv:
        print(f"dl-server: listening on 127.0.0.1:{port}", flush=True)
        srv.serve_forever()
