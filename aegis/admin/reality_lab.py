"""P0 VLESS/REALITY/Vision qualification in an isolated loopback network."""
import argparse,contextlib,hashlib,json,os,re,secrets,socket,subprocess,tempfile,threading,time,uuid,select
from pathlib import Path
from hysteria_lab import require,port,write,close,launch,exact,tcp_payload,attempt,wait,tcp_echo
SHA="cc4b84d3069569f297a61f04b914f2bb37e9d202fd7b84cb50def1fc30fd40e1"
def keys(binary):
    p=subprocess.run([str(binary),"x25519"],check=True,capture_output=True,text=True,timeout=4)
    vals=dict((a.strip(),b.strip()) for a,b in (line.split(":",1) for line in p.stdout.splitlines() if ":" in line))
    a,b=vals["PrivateKey"],vals["Password (PublicKey)"]
    require(all(re.fullmatch(r"[A-Za-z0-9_-]{43}",x) for x in (a,b)),"key format")
    return a,b
def parser(binary,cfg):
    p=subprocess.run([str(binary),"run","-test","-config",str(cfg)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5)
    require(p.returncode==0,"configuration parse failure")
@contextlib.contextmanager
def target(cert,key,port,root):
    with open(root/"tls.log","wb") as log:
        p=subprocess.Popen(["/usr/bin/openssl","s_server","-accept",f"127.0.0.1:{port}","-cert",str(cert),"-key",str(key),"-tls1_3","-alpn","h2","-www"],stdin=subprocess.DEVNULL,stdout=log,stderr=log)
        try:
            time.sleep(.3);require(p.poll() is None,"TLS fixture startup")
            yield p
        finally:close(p)
def run(binary,root,host_netns):
    require(os.readlink("/proc/self/ns/net")!=host_netns,"private namespace required")
    require({line.split(":",1)[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]}=={"lo"},"only loopback")
    with open(binary,"rb") as f:require(hashlib.file_digest(f,"sha256").hexdigest()==SHA,"unexpected binary")
    cert=root/"cert.pem";key=root/"key.pem"
    subprocess.run(["/usr/bin/openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=reality.lab.invalid","-addext","subjectAltName=DNS:reality.lab.invalid","-keyout",str(key),"-out",str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=8)
    private,password=keys(binary);short=secrets.token_hex(8);ident=str(uuid.uuid4());u=b"lab";p=secrets.token_hex(16).encode()
    with socket.socket() as echo:
        echo.bind(("127.0.0.1",0));echo.listen(8);echo.settimeout(.2)
        ep=echo.getsockname()[1];tls=port(socket.SOCK_STREAM);server=port(socket.SOCK_STREAM);proxy=port(socket.SOCK_STREAM)
        require(len({ep,tls,server,proxy})==4,"port collision")
        done=threading.Event();counts=[0,0];th=threading.Thread(target=tcp_echo,args=(echo,done,counts),daemon=True);th.start()
        sc=root/"server.json";cc=root/"client.json"
        server_config={"log":{"loglevel":"error"},"inbounds":[{"listen":"127.0.0.1","port":server,"protocol":"vless","settings":{"clients":[{"id":ident,"flow":"xtls-rprx-vision"}],"decryption":"none"},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"target":f"127.0.0.1:{tls}","serverNames":["reality.lab.invalid"],"privateKey":private,"shortIds":[short]}}}],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":str(ep)},{"action":"block","delay":"0"}]}}]}
        client_config={"log":{"loglevel":"error"},"inbounds":[{"listen":"127.0.0.1","port":proxy,"protocol":"socks","settings":{"auth":"password","accounts":[{"user":u.decode(),"pass":p.decode()}],"udp":False}}],"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":server,"users":[{"id":ident,"encryption":"none","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"raw","security":"reality","realitySettings":{"fingerprint":"chrome","serverName":"reality.lab.invalid","password":password,"shortId":short,"spiderX":"/"}}}]}
        write(sc,server_config);write(cc,client_config);parser(binary,sc);parser(binary,cc)
        f=lambda:tcp_payload(proxy,ep,u,p)
        try:
            with target(cert,key,tls,root):
                with launch(binary,"run",sc,root/"server.log") as srv:
                    time.sleep(.3);require(srv.poll() is None,"server startup")
                    with launch(binary,"run",cc,root/"client.log") as cli:
                        require(wait(f,8),"authenticated REALITY payload unavailable")
                        require(not attempt(lambda:tcp_payload(proxy,ep,u,b"wrong")),"local SOCKS auth accepted")
                        print("REALITY_VISION_PAYLOAD_AND_LOCAL_AUTH PASS",flush=True)
                        with socket.socket() as denied:
                            denied.bind(("127.0.0.1",0));denied.listen(1)
                            require(not attempt(lambda:tcp_payload(proxy,denied.getsockname()[1],u,p)),"unapproved loopback allowed")
                            require(not select.select([denied],[],[],.1)[0],"unapproved loopback connection reached target")
                        print("REALITY_OTHER_LOCAL_PORT_DENIED PASS",flush=True)
                        srv.kill();srv.wait(timeout=3);require(not attempt(f),"payload survived killed server")
                        print("REALITY_KILLED_SERVER_DENIED PASS",flush=True)
                with launch(binary,"run",sc,root/"server-recreated.log") as srv:
                    time.sleep(.3);start=time.monotonic()
                    with launch(binary,"run",cc,root/"client-recreated.log"):
                        require(wait(f,8),"recreated REALITY unavailable")
                    print("REALITY_RECREATE PASS seconds=%.3f"%(time.monotonic()-start),flush=True)
                    for badfield in ("uuid","shortId","password"):
                        bad=json.loads(json.dumps(client_config))
                        outbound=bad["outbounds"][0]
                        if badfield=="uuid":outbound["settings"]["vnext"][0]["users"][0]["id"]=str(uuid.uuid4())
                        elif badfield=="shortId":outbound["streamSettings"]["realitySettings"]["shortId"]=secrets.token_hex(8)
                        else:outbound["streamSettings"]["realitySettings"]["password"]=keys(binary)[1]
                        write(cc,bad);parser(binary,cc);before=counts[0]
                        with launch(binary,"run",cc,root/("negative-"+badfield+".log")):
                            require(not wait(f,3),"invalid "+badfield+" accepted")
                        require(counts[0]==before,"negative probe reached payload")
                        print("REALITY_REJECT_"+badfield.upper()+" PASS",flush=True)
        finally:done.set();th.join(1)
    print("REALITY_LAB PASS scope=private-loopback-only",flush=True)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--binary",required=True,type=Path);p.add_argument("--host-netns",required=True);a=p.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="reality-fixture-",dir=a.binary.resolve().parent) as td:run(a.binary.resolve(),Path(td),a.host_netns)
if __name__=="__main__":main()
