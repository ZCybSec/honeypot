#!/bin/bash
set -e

#################################
# Ultimate Honeypot Installer  #
#################################

BASE="/opt/ultimate-honeypot"

echo "[+] Updating system"
apt update && apt upgrade -y

echo "[+] Installing system dependencies"
apt install -y python3 python3-venv python3-pip openssh-server curl jq

echo "[+] Creating directories"
mkdir -p $BASE/{logs,templates}
cd $BASE

echo "[+] Creating Python virtual environment"
python3 -m venv venv
source venv/bin/activate

echo "[+] Installing Python libraries"
pip install --upgrade pip
pip install paramiko flask requests

echo "[+] Creating configuration"
cat <<EOF > config.json
{
  "ssh_port": 2222,
  "web_port": 8080,
  "dashboard_port": 5000,
  "max_attempts": 5
}
EOF

#################################
# Honeypot Engine (SSH + Web)   #
#################################

cat <<'EOF' > honeypot.py
import socket, threading, paramiko, json, datetime, os, uuid, requests
from flask import Flask, request, redirect, render_template

BASE="/opt/ultimate-honeypot"
LOGS=f"{BASE}/logs"

AUTH=f"{LOGS}/auth.log"
CMD=f"{LOGS}/commands.log"
WEB=f"{LOGS}/web.log"
SESS=f"{LOGS}/sessions.json"
ALERT=f"{LOGS}/alerts.log"

os.makedirs(LOGS, exist_ok=True)

with open(f"{BASE}/config.json") as f:
    CONFIG=json.load(f)

HOST_KEY=paramiko.RSAKey.generate(2048)
ATTEMPTS={}

def log(path,msg):
    with open(path,"a") as f:
        f.write(msg+"\n")

def geo(ip):
    try:
        return requests.get(f"https://ipapi.co/{ip}/country_name/",timeout=2).text.strip()
    except:
        return "Unknown"

################ SSH Honeypot ################

class SSHServer(paramiko.ServerInterface):
    def __init__(self,ip): self.ip=ip
    def check_auth_password(self,u,p):
        ATTEMPTS[self.ip]=ATTEMPTS.get(self.ip,0)+1
        log(AUTH,f"{datetime.datetime.now()} | {self.ip} | {geo(self.ip)} | {u}:{p}")
        if ATTEMPTS[self.ip] > CONFIG["max_attempts"]:
            log(ALERT,f"Bruteforce detected from {self.ip}")
        return paramiko.AUTH_SUCCESSFUL
    def check_channel_request(self,k,c): return paramiko.OPEN_SUCCEEDED
    def check_channel_shell_request(self,c): return True

def fake_cmd(cmd):
    cmds={
        "ls":"bin etc home var tmp\n",
        "pwd":"/root\n",
        "whoami":"root\n",
        "id":"uid=0(root) gid=0(root)\n",
        "uname -a":"Linux ubuntu 5.15.0\n",
        "ps aux":"root 1 0.0 init\n",
        "ip a":"eth0 inet 192.168.20.100/24\n",
        "ifconfig":"eth0 inet 192.168.20.100\n",
        "cat /etc/passwd":"root:x:0:0:root:/root:/bin/bash\n"
    }
    return cmds.get(cmd,f"bash: {cmd}: command not found\n")

def ssh_handler(c,a):
    ip=a[0]
    sid=str(uuid.uuid4())
    t=paramiko.Transport(c)
    t.add_server_key(HOST_KEY)
    t.start_server(server=SSHServer(ip))
    ch=t.accept(10)
    if not ch: return

    session={"session":sid,"ip":ip,"start":str(datetime.datetime.now()),"commands":[]}
    ch.send("Ubuntu 22.04 LTS\nroot@server:~# ")

    while True:
        cmd=ch.recv(1024).decode().strip()
        if not cmd: break
        session["commands"].append(cmd)
        log(CMD,f"{ip} | {cmd}")
        if cmd in ["exit","logout"]: break
        ch.send(fake_cmd(cmd))
        ch.send("root@server:~# ")

    session["end"]=str(datetime.datetime.now())
    open(SESS,"a").write(json.dumps(session)+"\n")
    t.close()

def start_ssh():
    s=socket.socket()
    s.bind(("0.0.0.0",CONFIG["ssh_port"]))
    s.listen(100)
    print("[+] SSH Honeypot running")
    while True:
        c,a=s.accept()
        threading.Thread(target=ssh_handler,args=(c,a)).start()

################ Web Honeypot ################

app=Flask(__name__)

@app.route("/")
def root(): return redirect("/login")

@app.route("/login",methods=["GET","POST"])
def login():
    if request.method=="POST":
        ip=request.remote_addr
        u=request.form.get("username")
        p=request.form.get("password")
        ua=request.headers.get("User-Agent")
        log(WEB,f"{datetime.datetime.now()} | {ip} | {u}:{p} | {ua}")
        return redirect("/admin")
    return render_template("login.html")

@app.route("/admin")
def admin():
    return render_template("admin.html")

@app.route("/dashboard")
def dashboard():
    stats={
        "ssh_attempts": sum(ATTEMPTS.values()),
        "unique_ips": len(ATTEMPTS),
        "alerts": sum(1 for _ in open(ALERT,"a+"))
    }
    return render_template("dashboard.html",stats=stats)

def start_web():
    app.run(host="0.0.0.0",port=CONFIG["web_port"])

threading.Thread(target=start_ssh,daemon=True).start()
start_web()
EOF

#################################
# HTML Templates                #
#################################

cat <<EOF > templates/login.html
<h2>Admin Login</h2>
<form method="POST">
<input name="username" placeholder="Username"><br>
<input name="password" type="password" placeholder="Password"><br>
<button>Login</button>
</form>
EOF

cat <<EOF > templates/admin.html
<h2>Admin Panel</h2>
<p>System Status: OK</p>
<a href="/dashboard">View Dashboard</a>
EOF

cat <<EOF > templates/dashboard.html
<h2>Honeypot Dashboard</h2>
<ul>
<li>Total SSH Attempts: {{ stats.ssh_attempts }}</li>
<li>Unique IPs: {{ stats.unique_ips }}</li>
<li>Alerts: {{ stats.alerts }}</li>
</ul>
EOF

#################################
# Run Script                    #
#################################

cat <<EOF > run.sh
#!/bin/bash
cd /opt/ultimate-honeypot
source venv/bin/activate
python3 honeypot.py
EOF

chmod +x run.sh

echo "===================================="
echo "[+] Installation completed"
echo "[+] Run honeypot with:"
echo "    /opt/ultimate-honeypot/run.sh"
echo "===================================="
