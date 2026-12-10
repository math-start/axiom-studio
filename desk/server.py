"""AXIOM Desk development server. Python 3.10+, no third-party packages."""
import argparse, getpass, hashlib, hmac, json, os, re, secrets, sqlite3, time
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlsplit
from contextlib import contextmanager

ROOT = Path(__file__).resolve().parent
DB = Path(os.environ.get("AXIOM_DB", str(ROOT / "desk.sqlite3")))
SECURE = os.environ.get("AXIOM_SECURE_COOKIE") == "1"
TTL = 86400 * 7
MAX_BODY = 2_000_000
LESSONS = json.loads((ROOT / "lessons.json").read_text(encoding="utf-8"))
BY_ID = {x["id"]: x for x in LESSONS}
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, login TEXT UNIQUE NOT NULL, password TEXT NOT NULL, name TEXT NOT NULL, role TEXT CHECK(role IN ('teacher','student')) NOT NULL, teacher_id INTEGER REFERENCES users(id));
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS invites(code TEXT PRIMARY KEY, teacher_id INTEGER NOT NULL REFERENCES users(id), expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY, teacher_id INTEGER NOT NULL REFERENCES users(id), student_id INTEGER NOT NULL REFERENCES users(id), title TEXT NOT NULL, description TEXT NOT NULL, due TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS submissions(task_id INTEGER PRIMARY KEY REFERENCES tasks(id), answer TEXT NOT NULL, submitted INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS progress(user_id INTEGER REFERENCES users(id), lesson_id TEXT, done INTEGER NOT NULL, PRIMARY KEY(user_id,lesson_id));
CREATE TABLE IF NOT EXISTS boards(user_id INTEGER PRIMARY KEY REFERENCES users(id), strokes TEXT NOT NULL);
"""
@contextmanager
def db():
    conn = sqlite3.connect(DB, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
def init():
    DB.parent.mkdir(parents=True, exist_ok=True)
    with db() as c:
        c.executescript(SCHEMA)
def password_hash(password):
    salt=secrets.token_hex(16)
    digest=hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt),600000).hex()
    return salt+":"+digest
def password_ok(password, encoded):
    salt,digest=encoded.split(":")
    check=hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt),600000).hex()
    return hmac.compare_digest(check,digest)
def clean(obj,key,limit=200, minimum=1):
    v=obj.get(key)
    if not isinstance(v,str) or not minimum<=len(v.strip())<=limit:
        raise ValueError("Проверьте поле: "+key)
    return v.strip()
def credentials(d):
    login=clean(d,"login",40).lower()
    if not re.fullmatch(r"[a-z0-9_.-]{3,40}",login): raise ValueError("Логин: 3–40 латинских символов, цифры, . _ -")
    p=d.get("password")
    if not isinstance(p,str) or not 10<=len(p)<=128: raise ValueError("Пароль: от 10 до 128 символов")
    return login,p
def create_user(c,d,role,teacher_id=None):
    login,p=credentials(d)
    name=clean(d,"name",80)
    cur=c.execute("INSERT INTO users(login,password,name,role,teacher_id) VALUES(?,?,?,?,?)",(login,password_hash(p),name,role,teacher_id))
    return cur.lastrowid
def public_user(u):
    return {k:u[k] for k in ("id","login","name","role")}
def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()
def login_session(c,uid):
    t=secrets.token_urlsafe(32)
    c.execute("DELETE FROM sessions WHERE expires<?",(int(time.time()),))
    c.execute("INSERT INTO sessions VALUES(?,?,?)",(digest(t),uid,int(time.time())+TTL))
    return t
def rows(c,sql,args=()):
    return [dict(r) for r in c.execute(sql,args).fetchall()]
class HttpError(Exception):
    def __init__(self,status,message):
        self.status,self.message=status,message
class Handler(BaseHTTPRequestHandler):
    def reply(self,status,data,mime="application/json; charset=utf-8",cookie=None):
        body=json.dumps(data,ensure_ascii=False).encode() if mime.startswith("application/json") else data
        self.send_response(status)
        self.send_header("Content-Type",mime)
        self.send_header("Content-Length",str(len(body)))
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("X-Frame-Options","DENY")
        self.send_header("Content-Security-Policy","default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header("Cache-Control","no-store")
        if cookie is not None:
            self.send_header("Set-Cookie",f"axiom_session={cookie}; Path=/; HttpOnly; SameSite=Strict; Max-Age={TTL if cookie else 0}"+("; Secure" if SECURE else ""))
        self.end_headers()
        self.wfile.write(body)
    def token(self):
        try:
            c=SimpleCookie(self.headers.get("Cookie",""))
            return c["axiom_session"].value if "axiom_session" in c else ""
        except Exception:
            return ""
    def user(self,c):
        u=c.execute("SELECT u.* FROM users u JOIN sessions s ON s.user_id=u.id WHERE s.token=? AND s.expires>?",(digest(self.token()),int(time.time()))).fetchone()
        if u is None: raise HttpError(401,"Войдите в аккаунт")
        return u
    def body(self):
        if self.headers.get("X-Axiom-Request")!="1": raise HttpError(403,"Недопустимый запрос")
        if not self.headers.get("Content-Type","").startswith("application/json"): raise HttpError(415,"Требуется JSON")
        n=int(self.headers.get("Content-Length","0"))
        if not 0<n<=MAX_BODY: raise HttpError(413,"Недопустимый размер запроса")
        d=json.loads(self.rfile.read(n))
        if not isinstance(d,dict): raise ValueError("Требуется объект")
        return d
    def do_GET(self): self.handle_request("GET")
    def do_POST(self): self.handle_request("POST")
    def handle_request(self,method):
        path=urlsplit(self.path).path
        static={"/":("index.html","text/html"),"/app.js":("app.js","text/javascript"),"/style.css":("style.css","text/css")}
        try:
            if method=="GET" and path in static:
                f,m=static[path]; return self.reply(200,(ROOT/"web"/f).read_bytes(),m+"; charset=utf-8")
            if not path.startswith("/api/"): raise HttpError(404,"Не найдено")
            d=self.body() if method=="POST" else {}
            with db() as c:
                result,cookie=self.api(c,method,path,d)
            self.reply(200,result,cookie=cookie)
        except HttpError as e: self.reply(e.status,{"error":e.message})
        except (ValueError,TypeError,KeyError,OverflowError): self.reply(400,{"error":"Проверьте введённые данные"})
        except sqlite3.IntegrityError: self.reply(409,{"error":"Запись уже существует или недоступна"})
        except Exception:
            self.log_error("Internal server error")
            self.reply(500,{"error":"Ошибка сервера"})
    def api(self,c,m,p,d):
        now=int(time.time())
        if m=="POST" and p=="/api/login":
            login,pw=credentials(d)
            u=c.execute("SELECT * FROM users WHERE login=?",(login,)).fetchone()
            if not u or not password_ok(pw,u["password"]): raise HttpError(401,"Неверный логин или пароль")
            return public_user(u),login_session(c,u["id"])
        if m=="POST" and p=="/api/register":
            code=clean(d,"code",64)
            inv=c.execute("SELECT * FROM invites WHERE code=? AND expires>?",(digest(code),now)).fetchone()
            if not inv: raise HttpError(400,"Приглашение недействительно")
            if c.execute("DELETE FROM invites WHERE code=?",(digest(code),)).rowcount!=1: raise HttpError(409,"Приглашение уже использовано")
            uid=create_user(c,d,"student",inv["teacher_id"])
            return public_user(c.execute("SELECT * FROM users WHERE id=?",(uid,)).fetchone()),login_session(c,uid)
        u=self.user(c); uid=u["id"]; teacher=u["role"]=="teacher"
        if m=="GET" and p=="/api/state":
            students=rows(c,"SELECT id,name,login FROM users WHERE teacher_id=?",(uid,)) if teacher else []
            field="t.teacher_id" if teacher else "t.student_id"
            tasks=rows(c,"SELECT t.*,u.name AS student_name,s.answer,s.submitted FROM tasks t JOIN users u ON u.id=t.student_id LEFT JOIN submissions s ON s.task_id=t.id WHERE "+field+"=? ORDER BY t.id DESC",(uid,))
            progress=rows(c,"SELECT p.lesson_id,p.user_id,u.name FROM progress p JOIN users u ON u.id=p.user_id WHERE "+("u.teacher_id=?" if teacher else "p.user_id=?"),(uid,))
            board=c.execute("SELECT strokes FROM boards WHERE user_id=?",(uid,)).fetchone()
            lessons=[{k:v for k,v in x.items() if k!="answer"} for x in LESSONS]
            return dict(user=public_user(u),students=students,tasks=tasks,progress=progress,lessons=lessons,board=json.loads(board[0]) if board else []),None
        if m=="POST" and p=="/api/logout":
            c.execute("DELETE FROM sessions WHERE token=?",(digest(self.token()),)); return {}, ""
        if m=="POST" and p=="/api/invite" and teacher:
            code=secrets.token_urlsafe(12)
            c.execute("INSERT INTO invites VALUES(?,?,?)",(digest(code),uid,now+86400))
            return {"code":code},None
        if m=="POST" and p=="/api/task" and teacher:
            sid=int(d["student_id"])
            if not c.execute("SELECT 1 FROM users WHERE id=? AND teacher_id=?",(sid,uid)).fetchone(): raise HttpError(403,"Ученик недоступен")
            due=clean(d,"due",10)
            from datetime import date
            date.fromisoformat(due)
            c.execute("INSERT INTO tasks(teacher_id,student_id,title,description,due) VALUES(?,?,?,?,?)",(uid,sid,clean(d,"title",120),clean(d,"description",5000),due)); return {},None
        if m=="POST" and p=="/api/submit" and not teacher:
            tid=int(d["task_id"])
            if not c.execute("SELECT 1 FROM tasks WHERE id=? AND student_id=?",(tid,uid)).fetchone(): raise HttpError(403,"Задание недоступно")
            c.execute("INSERT INTO submissions VALUES(?,?,?) ON CONFLICT(task_id) DO UPDATE SET answer=excluded.answer,submitted=excluded.submitted",(tid,clean(d,"answer",8000),now)); return {},None
        if m=="POST" and p=="/api/quiz" and not teacher:
            lesson=BY_ID.get(d.get("lesson_id"))
            if not lesson: raise HttpError(404,"Урок не найден")
            correct=type(d.get("choice")) is int and d["choice"]==lesson["answer"]
            if correct: c.execute("INSERT OR IGNORE INTO progress VALUES(?,?,?)",(uid,lesson["id"],now))
            return {"correct":correct},None
        if m=="POST" and p=="/api/board":
            strokes=d.get("strokes")
            if not isinstance(strokes,list) or len(strokes)>500: raise ValueError()
            for stroke in strokes:
                if not isinstance(stroke,list) or not 1<=len(stroke)<=2000: raise ValueError()
                for pt in stroke:
                    if not isinstance(pt,list) or len(pt)!=2 or any(type(v) not in (int,float) or not 0<=v<=1 for v in pt): raise ValueError()
            c.execute("INSERT INTO boards VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET strokes=excluded.strokes",(uid,json.dumps(strokes))); return {},None
        raise HttpError(403,"Действие недоступно")
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--host",default="127.0.0.1")
    parser.add_argument("--port",type=int,default=8000)
    parser.add_argument("--create-teacher",action="store_true")
    args=parser.parse_args(); init()
    if args.create_teacher:
        with db() as c: create_user(c,{"login":input("Логин: "),"name":input("Имя: "),"password":getpass.getpass("Пароль (10+ символов): ")},"teacher")
        print("Преподаватель создан"); return
    print(f"AXIOM Desk: http://{args.host}:{args.port}")
    ThreadingHTTPServer((args.host,args.port),Handler).serve_forever()
if __name__=="__main__": main()
