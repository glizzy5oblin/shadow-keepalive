"""End-to-end test: fake TLS ShadowStreamer that implements the exact protocol."""
import socket, ssl, subprocess, sys, os, time, struct
from logging.handlers import RotatingFileHandler

CERT_DIR = "/tmp/shadow_tls"; os.makedirs(CERT_DIR, exist_ok=True)
os.system(f"openssl req -x509 -newkey rsa:2048 -keyout {CERT_DIR}/key.pem -out {CERT_DIR}/cert.pem -days 1 -nodes -subj '/CN=ShadowStreamer' >/dev/null 2>&1")
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(f"{CERT_DIR}/cert.pem", f"{CERT_DIR}/key.pem")

def varint(n):
    out=bytearray()
    while True:
        b=n&0x7F; n>>=7
        if n: out.append(b|0x80)
        else: out.append(b); return bytes(out)
def tag(f,w): return varint((f<<3)|w)
def f_var(f,v): return tag(f,0)+varint(v)
def f_bytes(f,d): return tag(f,2)+varint(len(d))+d
def f_str(f,s): return f_bytes(f,s.encode())
def blade(): return f_var(1,3)+f_str(2,"3.5.4")+f_str(3,"ShadowManager")
def msg(req_f,req_b): return f_bytes(4,blade())+f_bytes(req_f,req_b)

def fake_server(conn, ready):
    sock = ctx.wrap_socket(conn, server_side=True)
    ready.set()
    ver = sock.recv(2)
    assert ver == b'\x00\x00', f"bad version {ver!r}"
    ln = struct.unpack(">h", sock.recv(2))[0]
    payload = sock.recv(ln)
    # parse: expect Message{sender=4, request=4=auth}
    def decode(p):
        i=0; out={}
        while i<len(p):
            k=p[i]; i+=1; fn=k>>3; wt=k&7
            if wt==0:
                v=s=0
                while True:
                    x=p[i]; i+=1; v|=(x&0x7F)<<s
                    if x<128: break
                    s+=7
                out[fn]=v
            elif wt==2:
                ln2=p[i]; i+=1; out[fn]=p[i:i+ln2]; i+=ln2
        return out
    m = decode(payload)
    auth = decode(m[4]) if 4 in m else {}  # sender
    req = decode(m[2]) if 2 in m else {}   # request -> authentication
    a = decode(req[4]) if 4 in req else {}
    assert a.get(1)==1 and a.get(2)==1, f"auth flags wrong: {a}"
    # reply: Message{reply=3 -> authentication{status=0, streamingToken}}
    reply_auth = f_var(1,0)+f_bytes(2,b"sometoken")
    reply_msg = f_bytes(3, f_bytes(4, reply_auth))
    frame_body = b'\x00\x00' + struct.pack(">h", len(reply_msg)) + reply_msg
    sock.sendall(frame_body)
    # now expect ping frames, reply with empty ping
    while True:
        try:
            ver2 = sock.recv(2)
            if not ver2: break
            ln2 = struct.unpack(">h", sock.recv(2))[0]
            p2 = sock.recv(ln2)
            reply_ping = b'\x00\x00' + struct.pack(">h", 4) + (f_bytes(3, f_bytes(2, b"")))
            sock.sendall(reply_ping)
        except (ConnectionResetError, OSError):
            break
    sock.close()

import threading
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
ready = threading.Event()
def accept_and_serve():
    fake_server(srv.accept()[0], ready)
t = threading.Thread(target=accept_and_serve, daemon=True)
t.start()
port = srv.getsockname()[1]
print(f"fake server on 127.0.0.1:{port}")

# run the daemon in --once mode against it
p = subprocess.run([sys.executable, "shadow_keepalive.py", "--host","127.0.0.1","--port",str(port),
                    "--once","--log-file","/dev/null"], capture_output=True, text=True, timeout=10)
print("rc:", p.returncode)
print("stdout:", p.stdout)
print("stderr:", p.stderr[-500:] if p.stderr else "")
# also verify status file written
print("status file exists:", os.path.exists("shadow_keepalive.status.json"))
sys.exit(0 if p.returncode==0 else 1)
