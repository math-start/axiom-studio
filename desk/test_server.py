import json, tempfile, threading, unittest
from pathlib import Path
from http.client import HTTPConnection
import server
class IntegrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        server.DB=Path(self.tmp.name)/"test.sqlite3"
        server.init()
        with server.db() as c:
            self.tid=server.create_user(c,dict(login="teacher",name="Учитель",password="test-password-123"),"teacher")
            server.create_user(c,dict(login="otherteacher",name="Другой",password="test-password-123"),"teacher")
        self.http=server.ThreadingHTTPServer(("127.0.0.1",0),server.Handler)
        self.thread=threading.Thread(target=self.http.serve_forever,daemon=True); self.thread.start()
    def tearDown(self):
        self.http.shutdown();self.http.server_close();self.thread.join();self.tmp.cleanup()
    def call(self,path,data=None,cookie=""):
        h={"Cookie":cookie}
        if data is not None: h.update({"Content-Type":"application/json","X-Axiom-Request":"1"})
        conn=HTTPConnection("127.0.0.1",self.http.server_port,timeout=10)
        conn.request("GET" if data is None else "POST","/api/"+path,None if data is None else json.dumps(data),h)
        r=conn.getresponse(); result=(r.status,json.loads(r.read()),(r.getheader("Set-Cookie") or "").split(";")[0]);conn.close();return result
    def login(self,login):
        status,_,cookie=self.call("login",dict(login=login,password="test-password-123"))
        self.assertEqual(status,200);return cookie
    def test_workflow_and_isolation(self):
        self.assertEqual(self.call("state")[0],401)
        teacher=self.login("teacher");other=self.login("otherteacher")
        code=self.call("invite",{},teacher)[1]["code"]
        info=dict(code=code,login="student",name="Ученик",password="test-password-123")
        status,u,student=self.call("register",info)
        self.assertEqual(status,200)
        self.assertEqual(self.call("register",info)[0],400)
        task=dict(student_id=u["id"],title="Задание",description="Решить пример",due="2027-01-10")
        self.assertEqual(self.call("task",task,other)[0],403)
        self.assertEqual(self.call("task",task,student)[0],403)
        self.assertEqual(self.call("task",task,teacher)[0],200)
        s=self.call("state",cookie=student)[1]
        self.assertNotIn("answer",s["lessons"][0])
        tid=s["tasks"][0]["id"]
        self.assertEqual(self.call("submit",dict(task_id=tid,answer="42"),student)[0],200)
        self.assertEqual(self.call("state",cookie=teacher)[1]["tasks"][0]["answer"],"42")
        self.assertEqual(self.call("state",cookie=other)[1]["tasks"],[])
        self.assertFalse(self.call("quiz",dict(lesson_id="fractions",choice=0),student)[1]["correct"])
        self.assertTrue(self.call("quiz",dict(lesson_id="fractions",choice=1),student)[1]["correct"])
        self.assertEqual(len(self.call("state",cookie=student)[1]["progress"]),1)
        self.assertEqual(self.call("board",dict(strokes=[[[.2,.3],[.4,.5]]]),student)[0],200)
        self.assertEqual(self.call("state",cookie=teacher)[1]["board"],[])
        self.assertEqual(self.call("state",cookie=student)[1]["board"],[[[.2,.3],[.4,.5]]])
        self.assertEqual(self.call("logout",{},student)[0],200)
        self.assertEqual(self.call("state",cookie=student)[0],401)
if __name__=="__main__": unittest.main()
