"""Single-instance web service. Mount a persistent volume at DATA_DIR."""
import os, time, secrets, hashlib, base64, threading, json, re
from pathlib import Path
from collections import defaultdict, deque
from flask import Flask, request, jsonify, send_from_directory, g, abort
from argon2.low_level import hash_secret_raw, Type
from cryptography.fernet import Fernet, InvalidToken

from email_validator import validate_email, EmailNotValidError
from inference import FOLDERS, available, predict

app = Flask(__name__, static_folder=None)
app.config['MAX_CONTENT_LENGTH'] = 2_000_000
root = Path(__file__).resolve().parent
store = Path(os.environ.get('DATA_DIR',root/'data'))
store.mkdir(parents=True,exist_ok=True)
if hasattr(os,'geteuid') and os.geteuid()==0 and str(store)=='/data':
    os.chown(store,1000,1000)
    os.setgroups([])
    os.setgid(1000)
    os.setuid(1000)
secure = os.environ.get('LOCAL_DEMO') != '1'
cookie = '__Host-sg' if secure else 'sg_preview'
sessions = {}
data_lock=threading.RLock()
def derive(password,salt):
    key=hash_secret_raw(password.encode(),salt,time_cost=3,memory_cost=65536,parallelism=2,hash_len=32,type=Type.ID)
    return Fernet(base64.urlsafe_b64encode(key))

def write_history(filename,box,items):
    payload=box.encrypt(json.dumps(items,ensure_ascii=False).encode())
    with data_lock:
        filename.write_bytes(payload)

session_life = 8*3600
limiter = defaultdict(deque)
mutex = threading.Lock()
slots = threading.BoundedSemaphore(3)
auth_slots = threading.BoundedSemaphore(2)
def limit(key, maximum, window=60):
    t=time.monotonic()
    with mutex:
        if len(limiter)>5000:
            for old in list(limiter):
                if not limiter[old] or limiter[old][-1]<t-3600:del limiter[old]
            if len(limiter)>10000:abort(429)
        q=limiter[key]
        while q and q[0]<t-window:q.popleft()
        if len(q)>=maximum:abort(429)
        q.append(t)

def digest(s):
    return hashlib.sha256(s.encode()).digest()

@app.before_request
def guard():
    if request.path=='/health':return
    if request.method=='POST':
        if request.headers.get('X-SignalGuard')!='1' or not request.is_json:abort(403)
        source=request.headers.get('Origin')
        if source and source!=('https://' if secure else 'http://')+request.host:abort(403)
    g.token=digest(request.cookies.get(cookie,''))
    with data_lock:
        g.account=sessions.get(g.token)
        if g.account and g.account[-1]<=time.time():
            sessions.pop(g.token,None)
            g.account=None
    if not g.account and request.path not in ('/','/login','/register','/logout','/login.js','/style.css'):abort(401)

@app.after_request
def headers(resp):
    resp.headers.update({'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"})
    if secure:resp.headers['Strict-Transport-Security']='max-age=31536000'
    return resp

@app.errorhandler(429)
def throttled(_):return jsonify(error='Too many attempts. Please wait before trying again.'),429

@app.get('/health')
def health():
    ok=all(available(k) for k in FOLDERS)
    return jsonify(ready=ok),200 if ok else 503

@app.get('/')
def home():
    return send_from_directory(root/'dist','index.html' if g.account else 'login.html')

@app.get('/<name>')
def asset(name):
    if not re.fullmatch(r'(style\.css|(?:login|model|app)\.js|research\.pdf|paper-[1-8]\.jpg)',name):abort(404)
    return send_from_directory(root/'dist',name)

@app.post('/register')
@app.post('/login')
def authenticate():
    ip=request.remote_addr
    if secure:ip=request.headers.get('X-Forwarded-For',ip).split(',')[-1].strip()
    limit(('auth',ip),30)
    obj=request.get_json()
    if not isinstance(obj,dict) or not all(type(obj.get(k))==str for k in ['email','password']):abort(400)
    password=obj['password']
    try:email=validate_email(obj['email'].strip(),check_deliverability=False).normalized.casefold()
    except EmailNotValidError:return jsonify(error='Enter a valid email address.'),400
    if not 10<=len(password)<=128:return jsonify(error='Use 10 to 128 characters for your password.'),400
    limit(('email',digest(email)),10)
    if not auth_slots.acquire(blocking=False):abort(429)
    try:
        uid=digest(email).hex()
        profile=store/(uid+'.profile')
        with data_lock:existing=profile.read_bytes() if profile.exists() else None
        salt=existing[:16] if existing else secrets.token_bytes(16)
        box=derive(password,salt)
        if request.path=='/register':
            limit(('signup',ip),12,3600)
            with data_lock:
                if profile.exists():return jsonify(error='Unable to register this address. Try signing in.'),409
                profile.write_bytes(salt+box.encrypt(b'account'))
        else:
            try:
                if not existing or box.decrypt(existing[16:])!=b'account':raise InvalidToken
            except InvalidToken:return jsonify(error='Email or password is incorrect.'),401
        sid=secrets.token_urlsafe(32)
        with data_lock:
            for old in [t for t,v in sessions.items() if v[-1]<=time.time()]:sessions.pop(old,None)
            sessions.pop(g.token,None)
            sessions[digest(sid)]=(uid,email,box,time.time()+session_life)
        result=jsonify(ok=True)
        result.set_cookie(cookie,sid,httponly=True,secure=secure,samesite='Lax',max_age=session_life,path='/')
        return result
    finally:auth_slots.release()

@app.post('/logout')
def logout():
    with data_lock:sessions.pop(g.token,None)
    resp=jsonify(ok=True)
    resp.delete_cookie(cookie,secure=secure,httponly=True,samesite='Lax',path='/')
    return resp

@app.get('/session')
def session():return jsonify(user=g.account[1])

@app.route('/history',methods=['GET','POST'])
def history():
    uid,email,box,_=g.account
    filename=store/(uid+'.scans')
    if request.method=='GET':
        with data_lock:
            items=json.loads(box.decrypt(filename.read_bytes())) if filename.exists() else []
        return jsonify(user=email,scans=items)
    items=request.get_json()
    if type(items)!=list or len(items)>200:abort(400)
    for item in items:
        if type(item)!=dict or set(item)!={'name','chat','score','date'}:abort(400)
        if type(item['score'])!=int or not 0<=item['score']<=100 or not all(type(item[k])==str and len(item[k])<120 for k in ('name','date')):abort(400)
        if type(item['chat'])!=list or not 1<=len(item['chat'])<=500:abort(400)
        for r in item['chat']:
            if type(r)!=list or len(r)!=2 or type(r[0])!=int or r[0] not in (0,1) or type(r[1])!=str or not 1<=len(r[1])<=3000:abort(400)
    write_history(filename,box,items)
    return jsonify(ok=True)

@app.get('/status')
def status():return jsonify(service='SignalGuard',available=[k for k in FOLDERS if available(k)])

@app.post('/predict')
def score():
    limit(('score',g.account[0]),30)
    obj=request.get_json()
    if type(obj)!=dict or type(obj.get('k'))!=int or type(obj.get('rows'))!=list:abort(400)
    if not slots.acquire(blocking=False):return jsonify(error='Busy, please retry.'),503
    try:return jsonify(predict(obj['k'],obj['rows']))
    except ValueError:return jsonify(error='Invalid message prefix.'),400
    finally:slots.release()

if __name__=='__main__':
    from waitress import serve
    serve(app,host='0.0.0.0' if secure else '127.0.0.1',port=int(os.getenv('PORT','8770')),threads=8,max_request_body_size=2000000,channel_timeout=180)

