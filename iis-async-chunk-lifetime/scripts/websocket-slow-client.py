import argparse, base64, hashlib, os, socket, struct, sys, time, urllib.parse

p = argparse.ArgumentParser()
p.add_argument("--url", required=True)
p.add_argument("--delay-ms", type=int, default=5)
p.add_argument("--receive-buffer", type=int, default=32768)
a = p.parse_args()
u = urllib.parse.urlparse(a.url)
query = urllib.parse.parse_qs(u.query)
expected_messages = int(query.get("iterations", ["4"])[0])
expected_bytes = int(query.get("size", [str(8 * 1024 * 1024)])[0]) * expected_messages
host = u.hostname or "127.0.0.1"
port = u.port or 80
path = u.path + (("?" + u.query) if u.query else "")
key = base64.b64encode(os.urandom(16)).decode()
s = socket.create_connection((host, port), timeout=15)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, a.receive_buffer)
s.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
resp = b""
while b"\r\n\r\n" not in resp:
    b = s.recv(4096)
    if not b: raise SystemExit("handshake closed")
    resp += b
head, buf = resp.split(b"\r\n\r\n", 1)
if b" 101 " not in head.split(b"\r\n",1)[0]:
    raise SystemExit("WebSocket handshake failed: " + head.decode(errors="replace"))
expected = base64.b64encode(hashlib.sha1((key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
if expected not in head:
    raise SystemExit("invalid Sec-WebSocket-Accept")
total=0
data_total=0
messages=0
close_received=False
deadline=time.time()+180
while time.time()<deadline:
    while len(buf)<2:
        b=s.recv(65536)
        if not b: break
        buf+=b
    if len(buf)<2: break
    b0,b1=buf[0],buf[1]; buf=buf[2:]
    opcode=b0&15; masked=bool(b1&128); length=b1&127
    if length==126:
        while len(buf)<2: buf+=s.recv(65536)
        length=struct.unpack("!H",buf[:2])[0]; buf=buf[2:]
    elif length==127:
        while len(buf)<8: buf+=s.recv(65536)
        length=struct.unpack("!Q",buf[:8])[0]; buf=buf[8:]
    mask=b""
    if masked:
        while len(buf)<4: buf+=s.recv(65536)
        mask,buf=buf[:4],buf[4:]
    remaining=length
    frame_bytes=0
    while remaining:
        if not buf:
            b=s.recv(min(65536,remaining))
            if not b: remaining=0; break
            buf+=b
        n=min(len(buf),remaining)
        chunk=buf[:n]; buf=buf[n:]
        if masked: chunk=bytes(v^mask[i%4] for i,v in enumerate(chunk))
        total+=len(chunk); frame_bytes+=len(chunk); remaining-=n
        if a.delay_ms: time.sleep(a.delay_ms/1000)
    if opcode in (1,2):
        messages+=1
        data_total+=frame_bytes
    if opcode==8:
        close_received=True
        break
    if opcode==9:
        # A pong is optional for this one-way local validation workload.
        pass
s.close()
if messages != expected_messages or data_total != expected_bytes or not close_received:
    print(f"WEBSOCKET_RESULT=FAIL data_bytes={data_total} expected_bytes={expected_bytes} messages={messages} expected_messages={expected_messages} close={close_received} total_frame_bytes={total}", file=sys.stderr)
    raise SystemExit(4)
print(f"WEBSOCKET_RESULT=PASS bytes={data_total} messages={messages} close={close_received}")
