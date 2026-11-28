import os, secrets, sqlite3, time
from flask import Flask, request, jsonify

app = Flask(__name__)

# ============ YOUR SETTINGS ============
PARENT_PASSWORD = "FamilySafe@2026"
# =======================================

DB = "family.db"
PORT = int(os.environ.get("PORT", 10000))

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

with db() as c:
    c.executescript("""
    CREATE TABLE IF NOT EXISTS devices(
        device_id TEXT PRIMARY KEY, name TEXT, lat REAL, lng REAL,
        battery INTEGER, charging INTEGER, accuracy REAL, last_seen INT
    );
    CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
    """)

def get_setting(k, default=None):
    with db() as c:
        r = c.execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone()
    return r["v"] if r else default

def put_setting(k, v):
    with db() as c:
        c.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (k, str(v)))

def current_api_key():
    k = get_setting("api_key")
    if k is None:
        k = "fs_" + secrets.token_urlsafe(24)
        put_setting("api_key", k)
    return k

def new_api_key():
    k = "fs_" + secrets.token_urlsafe(24)
    put_setting("api_key", k)
    return k

def revoke_api_key():
    put_setting("api_key", "")

def api_ok():
    k = current_api_key()
    if not k:
        return False
    return secrets.compare_digest(request.headers.get("X-API-Key", ""), k)

def parent_ok():
    return secrets.compare_digest(request.headers.get("X-Parent-Password", ""), PARENT_PASSWORD)

def get_devices():
    with db() as c:
        rows = c.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()
    now = int(time.time())
    out = []
    for r in rows:
        out.append({
            "device_id": r["device_id"], "name": r["name"],
            "lat": r["lat"], "lng": r["lng"],
            "battery": r["battery"], "charging": bool(r["charging"]),
            "accuracy": r["accuracy"],
            "seconds_ago": now - r["last_seen"],
        })
    return out

@app.get("/health")
def health():
    return jsonify(status="ok")

# ---------- Device pushes its own location/battery ----------
@app.post("/device/update")
def device_update():
    if not api_ok(): return jsonify(error="invalid or revoked api key"), 401
    d = request.get_json(force=True)
    with db() as c:
        c.execute("""INSERT INTO devices(device_id,name,lat,lng,battery,charging,accuracy,last_seen)
                     VALUES(?,?,?,?,?,?,?,?)
                     ON CONFLICT(device_id) DO UPDATE SET
                     name=excluded.name, lat=excluded.lat, lng=excluded.lng,
                     battery=excluded.battery, charging=excluded.charging,
                     accuracy=excluded.accuracy, last_seen=excluded.last_seen""",
                  (d["device_id"], d.get("name", "Unknown"), d.get("lat"), d.get("lng"),
                   d.get("battery"), int(d.get("charging", False)), d.get("accuracy"),
                   int(time.time())))
    return jsonify(status="ok")

# ---------- API: list devices directly (for apps/scripts) ----------
@app.get("/api/devices")
def api_devices():
    if not parent_ok(): return jsonify(error="wrong password"), 401
    return jsonify(devices=get_devices(), total=len(get_devices()))

# ---------- API key management ----------
@app.post("/admin/key/new")
def admin_key_new():
    if not parent_ok(): return jsonify(error="wrong password"), 401
    return jsonify(api_key=new_api_key())

@app.post("/admin/key/revoke")
def admin_key_revoke():
    if not parent_ok(): return jsonify(error="wrong password"), 401
    revoke_api_key()
    return jsonify(status="revoked")

@app.get("/admin/key/current")
def admin_key_current():
    if not parent_ok(): return jsonify(error="wrong password"), 401
    return jsonify(api_key=current_api_key())

@app.get("/admin")
def admin_page():
    return """<meta name=viewport content="width=device-width,initial-scale=1">
<body style="font-family:sans-serif;padding:16px;background:#111;color:#fff">
<h3>Family Safety - API Key Admin</h3>
<input id=p type=password placeholder="Parent password" style="width:100%;padding:10px"><br><br>
<button onclick="view_()" style="padding:12px">View Current Key</button>
<button onclick="gen()" style="padding:12px">Generate New Key</button>
<button onclick="rev()" style="padding:12px">Revoke Key</button>
<pre id=o style="white-space:pre-wrap;word-break:break-all"></pre>
<script>
async function call(path){
 const r=await fetch(path,{method:'POST',headers:{'X-Parent-Password':p.value}});
 o.textContent=JSON.stringify(await r.json());
}
async function view_(){
 const r=await fetch('/admin/key/current',{headers:{'X-Parent-Password':p.value}});
 o.textContent=JSON.stringify(await r.json());
}
function gen(){call('/admin/key/new')}
function rev(){call('/admin/key/revoke')}
</script>"""

# ---------- Parent dashboard ----------
@app.get("/dashboard/data")
def dashboard_data():
    if not parent_ok(): return jsonify(error="wrong password"), 401
    return jsonify(devices=get_devices())

@app.get("/dashboard")
def dashboard_page():
    return r"""<!doctype html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Family Safety Dashboard</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/leaflet.js"></script>
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/leaflet.min.css">
<style>
body{margin:0;background:#111;color:#fff;font-family:sans-serif}
#login{padding:30px;text-align:center}
input{padding:12px;width:260px;border-radius:8px;border:0}
button{padding:12px 20px;border-radius:8px;border:0;background:#34d399;font-weight:bold;margin-left:8px}
#map{height:50vh;width:100%}
#list{padding:12px}
.card{background:#1b1b24;border-radius:12px;padding:14px;margin-bottom:10px}
.ok{color:#34d399}.warn{color:#fbbf24}.bad{color:#f87171}
</style></head><body>
<div id="login">
<h2>Family Safety Dashboard</h2>
<input id="pw" type="password" placeholder="Parent password">
<button onclick="login()">Login</button>
</div>
<div id="app" style="display:none">
<div id="map"></div>
<div id="list"></div>
</div>
<script>
let pw="", map, markers={};
function login(){
 pw=document.getElementById('pw').value;
 document.getElementById('login').style.display='none';
 document.getElementById('app').style.display='block';
 map=L.map('map').setView([20.5,78.9],5);
 L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png').addTo(map);
 load(); setInterval(load,10000);
}
async function load(){
 const r=await fetch('/dashboard/data',{headers:{'X-Parent-Password':pw}});
 const j=await r.json();
 if(j.error){alert(j.error);return}
 const list=document.getElementById('list'); list.innerHTML='';
 j.devices.forEach(d=>{
  if(d.lat && d.lng){
   if(!markers[d.device_id]) markers[d.device_id]=L.marker([d.lat,d.lng]).addTo(map);
   markers[d.device_id].setLatLng([d.lat,d.lng]).bindPopup(d.name);
  }
  const age = d.seconds_ago<120?'ok':(d.seconds_ago<900?'warn':'bad');
  const mins = Math.floor(d.seconds_ago/60);
  list.innerHTML += `<div class="card">
   <b>${d.name}</b><br>
   Battery: ${d.battery!=null?d.battery+'%':'-'} ${d.charging?'(charging)':''}<br>
   Last update: <span class="${age}">${mins} min ago</span>
  </div>`;
 });
}
</script></body></html>"""

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT)
