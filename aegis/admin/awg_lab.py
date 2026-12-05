"""AWG 3.1 lab for a disposable Linux CI VM only; never use production keys."""
import argparse,contextlib,os,pathlib,re,secrets,socket,subprocess,sys,tempfile,time
from pathlib import Path
A="aegis-awg-a"; B="aegis-awg-b"; IF_A="awga"; IF_B="awgb"
IP="/usr/sbin/ip"; PY="/usr/bin/python3"

def require(v,msg):
    if not v:raise RuntimeError(msg)
def run(args,timeout=8,stdin=None):
    p=subprocess.run([str(x) for x in args],input=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if p.returncode:
        # Fixture keys and UUIDs must never be printed, even from parser stderr.
        msg=p.stderr.decode(errors="replace")[-600:]
        msg=re.sub(r"[A-Za-z0-9+/=_-]{24,}","[redacted]",msg)
        raise RuntimeError("command failed: "+str(args[0])+" status="+str(p.returncode)+" diagnostic="+msg.strip())
    return p.stdout
def ns(name,*args):return [IP,"netns","exec",name,*args]
def ip(name,*args):return run([IP,"-n",name,*args])
def key(awg):
    k=run([awg,"genkey"]).strip()
    require(re.fullmatch(rb"[A-Za-z0-9+/]{43}=",k) is not None,"key format")
    q=run([awg,"pubkey"],stdin=k+b"\n").strip()
    require(re.fullmatch(rb"[A-Za-z0-9+/]{43}=",q) is not None,"pubkey format")
    return k.decode(),q.decode()
def stop(p):
    if p.poll() is None:
        p.terminate()
        try:p.wait(timeout=2)
        except subprocess.TimeoutExpired:p.kill();p.wait(timeout=2)
def proc(args,root,stack):
    p=subprocess.Popen([str(x) for x in args],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
        env={"PATH":"/usr/sbin:/usr/bin:/bin","HOME":str(root),"LOG_LEVEL":"error","GOMAXPROCS":"2","GOMEMLIMIT":"48MiB"})
    stack.callback(stop,p);return p
def wait(f,timeout=12):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        try:
            if f():return True
        except (OSError,RuntimeError,subprocess.SubprocessError):pass
        time.sleep(.2)
    return False
def config(priv,pub,hp,peer,endpoint,port):
    return ("[Interface]\nPrivateKey = "+priv+"\nListenPort = "+str(port)+"\n"
        "S1 = 16\nS2 = 16\nS3 = 16\nS4 = 16\nH1 = 10001\nH2 = 10002\nH3 = 10003\nH4 = 10004\n"
        "HeaderProtectionKey = "+hp+"\nRandomTrailers = on\nDisableCookies = off\n"
        "[Peer]\nPublicKey = "+pub+"\nAllowedIPs = "+peer+"/32\nEndpoint = "+endpoint+"\n")
ECHO=r"""
import socket,select
with socket.socket() as tcp,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
    tcp.bind(("10.77.0.2",19071));tcp.listen(8)
    udp.bind(("10.77.0.2",19071))
    while True:
        ready,_,_=select.select([tcp,udp],[],[],1)
        for s in ready:
            if s is udp:
                b,a=udp.recvfrom(256);udp.sendto(b[::-1],a)
            else:
                conn,_=tcp.accept()
                with conn:
                    conn.settimeout(1);b=b""
                    try:
                        while len(b)<32:
                            x=conn.recv(32-len(b))
                            if not x:break
                            b+=x
                        if len(b)==32:conn.sendall(b[::-1])
                    except OSError:pass
"""
PAYLOAD=r"""
import socket,secrets,sys
kind=sys.argv[1];nonce=secrets.token_bytes(32)
with socket.socket(socket.AF_INET,socket.SOCK_STREAM if kind=="tcp" else socket.SOCK_DGRAM) as s:
    s.settimeout(2)
    s.connect(("10.77.0.2",19071));s.sendall(nonce)
    b=b""
    while len(b)<32:
        v=s.recv(32-len(b))
        if not v:break
        b+=v
    if b!=nonce[::-1]:raise SystemExit(2)
"""
def payload(kind):
    try:run(ns(A,PY,"-c",PAYLOAD,kind),timeout=4);return True
    except (RuntimeError,subprocess.SubprocessError):return False
def inspect(awg,namespace,iface):
    # Read private configuration only into process memory, never into CI logs.
    out=run(ns(namespace,awg,"showconf",iface)).decode()
    values={}
    for line in out.splitlines():
        if "=" in line:
            k,v=line.split("=",1);values[k.strip().lower()]=v.strip()
    require(values.get("randomtrailers","").lower() in ("on","1","true"),"AWG 3.1 trailers not enabled")
    require(values.get("disablecookies","off").lower() in ("off","0","false"),"cookie protection disabled")
    require(values.get("headerprotectionkey"),"header protection absent")
def lab(go,awg,root,host_ns):
    require(os.geteuid()==0 and os.readlink("/proc/self/ns/net")!=host_ns,"isolated root network required")
    require({line.split(":",1)[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]}=={"lo"},"unexpected interface")
    require(Path("/dev/net/tun").is_char_device(),"TUN unavailable")
    # Outer mount namespace must be private; /run is replaced by private tmpfs.
    run(["/usr/bin/mount","--make-rprivate","/"])
    run(["/usr/bin/mount","-t","tmpfs","-o","mode=0755,size=4m","tmpfs","/run"])
    created=[]
    try:
        for n in (A,B):
            run([IP,"netns","add",n]);created.append(n);ip(n,"link","set","lo","up")
        run([IP,"link","add","aegisva","type","veth","peer","name","aegisvb"])
        run([IP,"link","set","aegisva","netns",A]);run([IP,"link","set","aegisvb","netns",B])
        for n,dev,addr in ((A,"aegisva","198.18.0.1/30"),(B,"aegisvb","198.18.0.2/30")):
            ip(n,"addr","add",addr,"dev",dev);ip(n,"link","set",dev,"up")
        ka,pa=key(awg);kb,pb=key(awg);hp,_=key(awg)
        ca=root/"a.conf";cb=root/"b.conf"
        ca.write_text(config(ka,pb,hp,"10.77.0.2","198.18.0.2:19062",19061));ca.chmod(0o600)
        cb.write_text(config(kb,pa,hp,"10.77.0.1","198.18.0.1:19061",19062));cb.chmod(0o600)
        with contextlib.ExitStack() as stack:
            for n,iface,addr,cfg in ((A,IF_A,"10.77.0.1/30",ca),(B,IF_B,"10.77.0.2/30",cb)):
                p=proc(ns(n,go,"-f",iface),root,stack)
                require(wait(lambda: p.poll() is None and Path("/run/amneziawg/"+iface+".sock").is_socket()),"AWG userspace interface unavailable")
                run(ns(n,awg,"setconf",iface,cfg))
                ip(n,"addr","add",addr,"dev",iface);ip(n,"link","set",iface,"mtu","1280","up")
                inspect(awg,n,iface)
            echo=proc(ns(B,PY,"-c",ECHO),root,stack)
            require(wait(lambda: echo.poll() is None and payload("tcp"),20),"AWG TCP payload unavailable")
            require(wait(lambda: payload("udp"),10),"AWG UDP payload unavailable")
            hs=run(ns(A,awg,"show",IF_A,"latest-handshakes")).decode().split()
            require(len(hs)==2 and hs[1].isdigit() and int(hs[1])>0,"no authenticated handshake")
            print("AWG_3_1_RANDOM_TRAILERS_HEADER_PROTECTION_TCP_UDP PASS",flush=True)
            run(ns(B,awg,"set",IF_B,"peer",pa,"remove"))
            require(not payload("tcp") and not payload("udp"),"revoked peer still passes payload")
            print("AWG_REVOKED_PEER_DENIED PASS",flush=True)
            run(ns(B,awg,"setconf",IF_B,cb))
            # Reset the test client's peer to force a new session, not just reuse old keys.
            run(ns(A,awg,"set",IF_A,"peer",pb,"remove"));run(ns(A,awg,"setconf",IF_A,ca))
            require(wait(lambda:payload("tcp"),20) and wait(lambda:payload("udp"),10),"AWG restored peer unavailable")
            print("AWG_RESTORED_PEER PASS",flush=True)
    finally:
        for n in reversed(created):
            try:run([IP,"netns","del",n])
            except (RuntimeError,subprocess.SubprocessError):pass
        run(["/usr/bin/umount","-R","/run"])
    print("AWG_LAB PASS scope=private-veth-only",flush=True)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--go",required=True,type=Path);p.add_argument("--awg",required=True,type=Path);p.add_argument("--host-netns",required=True);p.add_argument("--host-mntns",required=True);p.add_argument("--disposable-ci",action="store_true",required=True);a=p.parse_args()
    require(os.readlink("/proc/self/ns/mnt")!=a.host_mntns,"private mount namespace required")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="awg-fixture-",dir=a.go.resolve().parent) as td:lab(a.go.resolve(),a.awg.resolve(),Path(td),a.host_netns)
if __name__=="__main__":main()
