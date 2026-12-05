"""Hysteria 2 P0 qualification, loopback-only private network namespace.
Requires an independently verified upstream binary; no download or deployment.
"""
import argparse,contextlib,hashlib,json,os,secrets,socket,subprocess,tempfile,threading,time,heapq,select,concurrent.futures
from pathlib import Path

SHA="fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2"
def require(v,msg):
    if not v:raise RuntimeError(msg)
def port(kind):
    with socket.socket(socket.AF_INET,kind) as s:
        s.bind(("127.0.0.1",0));return s.getsockname()[1]
def write(p,v):
    p.write_text(json.dumps(v));p.chmod(0o600)
def close(p):
    if p.poll() is None:
        p.terminate()
        try:p.wait(timeout=2)
        except subprocess.TimeoutExpired:p.kill();p.wait(timeout=2)
@contextlib.contextmanager
def launch(binary,mode,config,log):
    with open(log,"wb") as f:
        p=subprocess.Popen([str(binary),mode,"-c",str(config)],stdin=subprocess.DEVNULL,stdout=f,stderr=f,
            env={"PATH":"/usr/bin:/bin","HOME":str(config.parent),"GOMEMLIMIT":"40MiB","GOMAXPROCS":"2"})
        try:yield p
        finally:close(p)
def exact(s,n):
    out=b""
    while len(out)<n:
        b=s.recv(n-len(out))
        if not b:raise OSError("EOF")
        out+=b
    return out
def tcp_payload(proxy,target,u,p):
    nonce=secrets.token_bytes(32)
    with socket.create_connection(("127.0.0.1",proxy),timeout=1.5) as s:
        s.settimeout(2);s.sendall(b"\x05\x01\x02")
        require(exact(s,2)==b"\x05\x02","SOCKS auth method")
        s.sendall(b"\x01"+bytes([len(u)])+u+bytes([len(p)])+p)
        require(exact(s,2)==b"\x01\x00","SOCKS auth")
        s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01"+target.to_bytes(2,"big"))
        h=exact(s,4);require(h[:3]==b"\x05\x00\x00","SOCKS connect")
        n={1:4,4:16}.get(h[3]);n=exact(s,1)[0] if h[3]==3 else n
        require(n is not None and n>0,"SOCKS address");exact(s,n+2)
        s.sendall(nonce);return exact(s,32)==nonce[::-1]
def udp_payload(forward,timeout=2):
    nonce=secrets.token_bytes(32)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.settimeout(timeout);s.sendto(nonce,("127.0.0.1",forward));return s.recv(256)==nonce[::-1]
def attempt(f):
    try:return f() is True
    except (OSError,RuntimeError):return False
def wait(f,seconds=8):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if attempt(f):return True
        time.sleep(.15)
    return False
def tcp_echo(s,done,counters):
    while not done.is_set():
        try:
            c,_=s.accept()
            with c:
                c.settimeout(1);b=exact(c,32);counters[0]+=1;c.sendall(b[::-1])
        except OSError:pass
def udp_echo(s,done,counters):
    while not done.is_set():
        try:
            b,a=s.recvfrom(256);counters[1]+=1;s.sendto(b[::-1],a)
        except OSError:pass
@contextlib.contextmanager
def impair(server):
    """One-client loopback UDP relay; every 13th packet per direction is dropped."""
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1",0));sock.setblocking(False)
        stop=threading.Event();counts={"received":[0,0],"dropped":[0,0],"forwarded":[0,0],"overflow":0}
        def pump():
            peer=None;queue=[];seq=0
            while not stop.is_set():
                now=time.monotonic()
                while queue and queue[0][0]<=now:
                    _,_,packet,to,side=heapq.heappop(queue)
                    try:sock.sendto(packet,to);counts["forwarded"][side]+=1
                    except OSError:counts["overflow"]+=1
                ready,_,_=select.select([sock],[],[],.005)
                if not ready:continue
                try:packet,addr=sock.recvfrom(65535)
                except BlockingIOError:continue
                if addr==server:
                    if peer is None:continue
                    to=peer;side=1
                elif addr[0]=="127.0.0.1" and (peer is None or peer==addr):
                    peer=addr;to=server;side=0
                else:continue
                counts["received"][side]+=1
                if counts["received"][side]%13==0:
                    counts["dropped"][side]+=1;continue
                if len(queue)>=512:counts["overflow"]+=1;continue
                seq+=1;heapq.heappush(queue,(time.monotonic()+.015,seq,packet,to,side))
        worker=threading.Thread(target=pump,daemon=True);worker.start()
        try:yield sock.getsockname()[1],counts
        finally:stop.set();worker.join(2);require(not worker.is_alive(),"relay cleanup")
def run(binary,root,host_netns):
    require(os.readlink("/proc/self/ns/net")!=host_netns,"private network required")
    require({line.split(":",1)[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]}=={"lo"},"only loopback permitted")
    with open(binary,"rb") as f:require(hashlib.file_digest(f,"sha256").hexdigest()==SHA,"binary digest mismatch")
    cert=root/"cert.pem";key=root/"key.pem"
    subprocess.run(["/usr/bin/openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=hy2.lab.invalid","-addext","subjectAltName=DNS:hy2.lab.invalid","-keyout",str(key),"-out",str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=8)
    auth=secrets.token_hex(24);u=b"lab";p=secrets.token_hex(16).encode()
    with socket.socket() as tcp,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
        tcp.bind(("127.0.0.1",0));tcp.listen(8);tcp.settimeout(.2)
        udp.bind(("127.0.0.1",0));udp.settimeout(.2)
        tp=tcp.getsockname()[1];up=udp.getsockname()[1];sp=port(socket.SOCK_DGRAM)
        proxy=port(socket.SOCK_STREAM);forward=port(socket.SOCK_DGRAM)
        require(len({sp,up,forward})==3 and proxy!=tp,"port collision")
        done=threading.Event();counts=[0,0]
        threads=[threading.Thread(target=tcp_echo,args=(tcp,done,counts),daemon=True),threading.Thread(target=udp_echo,args=(udp,done,counts),daemon=True)]
        for t in threads:t.start()
        server=root/"server.json";client=root/"client.json"
        write(server,{"listen":f"127.0.0.1:{sp}","tls":{"cert":str(cert),"key":str(key),"sniGuard":"strict"},"auth":{"type":"password","password":auth}})
        cfg={"server":f"127.0.0.1:{sp}","auth":auth,"tls":{"sni":"hy2.lab.invalid","insecure":False,"ca":str(cert)},"socks5":{"listen":f"127.0.0.1:{proxy}","username":u.decode(),"password":p.decode()},"udpForwarding":[{"listen":f"127.0.0.1:{forward}","remote":f"127.0.0.1:{up}"}],"lazy":False}
        write(client,cfg)
        f=lambda:tcp_payload(proxy,tp,u,p)
        try:
            with launch(binary,"server",server,root/"server.log") as srv:
                time.sleep(.4);require(srv.poll() is None,"server failed startup")
                with launch(binary,"client",client,root/"client.log") as cli:
                    require(wait(f),"TCP payload unavailable")
                    require(wait(lambda:udp_payload(forward)),"UDP payload unavailable")
                    require(not attempt(lambda:tcp_payload(proxy,tp,u,b"wrong")),"wrong SOCKS auth accepted")
                    print("HY2_TCP_UDP_AND_LOCAL_AUTH PASS",flush=True)
                    srv.kill();srv.wait(timeout=3)
                    require(not attempt(f),"payload passed with server killed")
                    print("HY2_FAULT_ISOLATION PASS",flush=True)
                with launch(binary,"server",server,root/"server-recovered.log") as srv2:
                    time.sleep(.4);start=time.monotonic()
                    with launch(binary,"client",client,root/"client-recovered.log"):
                        require(wait(f),"recovery TCP unavailable")
                        require(wait(lambda:udp_payload(forward)),"recovery UDP unavailable")
                    print("HY2_RECREATE PASS seconds=%.3f"%(time.monotonic()-start),flush=True)
                    for field in ("auth","tls"):
                        bad=json.loads(json.dumps(cfg))
                        if field=="auth":bad["auth"]="incorrect-"+auth
                        else:bad["tls"]["sni"]="wrong.lab.invalid"
                        write(client,bad);before=counts[:]
                        with launch(binary,"client",client,root/("negative-"+field+".log")) as badcli:
                            require(not wait(f,3),"invalid "+field+" accepted")
                            require(badcli.poll() is not None,"invalid "+field+" client did not reject promptly")
                        require(counts==before,"negative probe reached echo")
                        print("HY2_REJECT_"+field.upper()+" PASS",flush=True)
                    # Use a real UDP relay to impair QUIC; never touch host tc/firewall.
                    with impair(("127.0.0.1",sp)) as (relay,stats):
                        impaired=json.loads(json.dumps(cfg));impaired["server"]=f"127.0.0.1:{relay}"
                        write(client,impaired)
                        with launch(binary,"client",client,root/"impaired.log"):
                            require(wait(f,12),"impaired connection failed")
                            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as workers:
                                results=list(workers.map(lambda _:attempt(f),range(24)))
                            require(all(results),"impaired concurrent TCP failed")
                            delivered=sum(attempt(lambda:udp_payload(forward,.7)) for _ in range(20))
                            require(delivered>=15,"excessive UDP loss in fixture")
                            require(sum(stats["dropped"])>0 and stats["overflow"]==0,"impairment not exercised")
                            print("HY2_IMPAIRMENT PASS",json.dumps({"tcp_pass":sum(results),"tcp_total":24,"udp_delivered":delivered,"udp_total":20,"quic_packets_received":stats["received"],"quic_packets_dropped":stats["dropped"],"one_way_delay_ms":15},sort_keys=True),flush=True)

        finally:
            done.set()
            for t in threads:t.join(1)
    print("HY2_LAB PASS scope=private-loopback-only",flush=True)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--binary",required=True,type=Path);p.add_argument("--host-netns",required=True);a=p.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="hy2-fixture-",dir=a.binary.resolve().parent) as td:run(a.binary.resolve(),Path(td),a.host_netns)
if __name__=="__main__":main()
