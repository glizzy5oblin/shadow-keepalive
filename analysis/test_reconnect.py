"""Reconnect test: server actively drops conn1; client must back off + reconnect to conn2."""
import socket, ssl, struct, threading, time, subprocess, sys
sys.path.insert(0,".")
CERT="/tmp/shadow_tls/cert.pem"; KEY="/tmp/shadow_tls/key.pem"
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(CERT,KEY)
def varint(n):
    out=bytearray()
    while True:
        b=n&0x7F; n>>=7
        if n: out.append(b|0x80)
        else: out.append(b); return bytes(out)
def tag(f,w): return varint((f<<3)|w)
def f_var(f,v): return tag(f,0)+varint(v)
def f_bytes(f,d): return tag(f,2)+varint(len(d))+d
def auth_reply():
    auth=f_var(1,0)+f_bytes(2,b"tok"); return f_bytes(3,f_bytes(4,auth))
def ping_reply(): return f_bytes(3, f_bytes(2, b""))
def send(s,data): s.sendall(b'\x00\x00'+struct.pack(">h",len(data))+data)

def serve_one(sock,label,close_after=0):
    try:
        s=ctx.wrap_socket(sock,server_side=True)
        s.recv(2); ln=struct.unpack(">h",s.recv(2))[0]; s.recv(ln)   # auth req
        send(s,auth_reply()); print(f"[{label}] auth served",flush=True)
        n=0
        while True:
            v=s.recv(2)
            if not v: print(f"[{label}] EOF",flush=True); break
            ln=struct.unpack(">h",s.recv(2))[0]; s.recv(ln)          # ping req
            send(s,ping_reply()); n+=1
            print(f"[{label}] ping {n} served",flush=True)
            if close_after and n>=close_after:
                print(f"[{label}] ACTIVELY CLOSING after {n} pings",flush=True); break
    except Exception as e: print(f"[{label}] exc {type(e).__name__} {e}",flush=True)
    finally:
        try: s.close()
        except: pass

srv=socket.socket(); srv.bind(("127.0.0.1",0)); srv.listen(2)
port=srv.getsockname()[1]
def accept_loop():
    serve_one(srv.accept()[0],"conn1",close_after=1)  # drop after 1 ping -> forces reconnect
    time.sleep(0.3)
    serve_one(srv.accept()[0],"conn2",close_after=0)  # keep conn2 open
threading.Thread(target=accept_loop,daemon=True).start()
print("server on",port,flush=True)

open("reconnect.log","w").close()   # truncate so counts are clean
p=subprocess.Popen([sys.executable,"shadow_keepalive.py","--host","127.0.0.1","--port",str(port),
                    "--interval","1","--backoff-base","0.5","--backoff-max","2",
                    "--log-file","reconnect.log","--status-file","reconnect.status.json"],
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
time.sleep(4); p.terminate()
try: p.wait(timeout=2)
except: p.kill()
log=open("reconnect.log").read()
auth=log.count("authenticated"); recon=log.count("reconnecting in")
print("=== LOG ===\n"+log)
print("=== SUMMARY ===")
print("authenticated:",auth," reconnects:",recon)
print("PASS" if auth>=2 and recon>=1 else "FAIL")
sys.exit(0 if (auth>=2 and recon>=1) else 1)
