import hashlib, json, secrets
from django.test import TestCase, Client
from .models import Workspace

def pw(value):
    salt=secrets.token_hex(16)
    return salt+':'+hashlib.scrypt(value.encode(),salt=salt.encode(),n=16384,r=8,p=1,dklen=32).hex()

class AtlasApiTests(TestCase):
    def setUp(self):
        self.owner={'id':'owner-1','name':'Owner','email':'owner@example.test','password':pw('OwnerTesting!23'),'role':'owner','active':True,'permissions':[]}
        self.student={'id':'student-1','name':'Student','email':'student@example.test','password':pw('StudentTest!23'),'role':'student','active':True,'permissions':[]}
        self.course={'id':'course-1','title':'Pilot','version':1,'published':True,'lessons':[{'id':'lesson-1','title':'Welcome','type':'Reading','text':'Text'}],'modules':[]}
        Workspace.objects.create(key='default',payload={'users':[self.owner,self.student],'courses':[self.course],'enrollments':[],'history':[],'bank':[],'paths':[],'tickets':[],'alerts':[],'rules':[],'certs':[],'jobs':[],'events':[],'audit':[],'settings':{'brand':'Atlas'}})
        self.client=Client()
    def test_login_and_role_filtered_state(self):
        r=self.client.post('/login',data=json.dumps({'email':self.student['email'],'password':'StudentTest!23'}),content_type='application/json')
        self.assertEqual(r.status_code,200)
        self.assertNotIn('password',r.json()['users'][0])
        self.assertEqual(r.json()['users'][0]['id'],self.student['id'])
        self.assertEqual(self.client.get('/state').status_code,200)
    def test_student_cannot_toggle_users_and_owner_can_enroll(self):
        self.client.post('/login',data=json.dumps({'email':self.student['email'],'password':'StudentTest!23'}),content_type='application/json')
        denied=self.client.post('/action',data=json.dumps({'action':'toggle','id':self.student['id']}),content_type='application/json',HTTP_X_ATLAS='1')
        self.assertEqual(denied.status_code,400)
        self.client.post('/logout',data='{}',content_type='application/json')
        self.client.post('/login',data=json.dumps({'email':self.owner['email'],'password':'OwnerTesting!23'}),content_type='application/json')
        ok=self.client.post('/action',data=json.dumps({'action':'assign','users':[self.student['id']],'courses':[self.course['id']]}),content_type='application/json',HTTP_X_ATLAS='1')
        self.assertEqual(ok.status_code,200)
        self.assertEqual(len(ok.json()['enrollments']),1)

    def test_quiz_completion_certificate_approval_and_download(self):
        payload=Workspace.objects.get(pk='default').payload
        payload['courses'][0]['lessons']=[{'id':'quiz-1','title':'Check','type':'Quiz','questions':[{'title':'One plus one?','options':['2','3'],'answer':0,'explanation':'Two'}]}]
        Workspace.objects.filter(pk='default').update(payload=payload)
        self.client.post('/login',data=json.dumps({'email':self.owner['email'],'password':'OwnerTesting!23'}),content_type='application/json')
        assigned=self.client.post('/action',data=json.dumps({'action':'assign','users':[self.student['id']],'courses':[self.course['id']]}),content_type='application/json').json()
        enrollment=assigned['enrollments'][0]['id']
        self.client.post('/logout',data='{}',content_type='application/json')
        self.client.post('/login',data=json.dumps({'email':self.student['email'],'password':'StudentTest!23'}),content_type='application/json')
        done=self.client.post('/action',data=json.dumps({'action':'complete','id':enrollment,'l':'quiz-1','answers':[0]}),content_type='application/json')
        self.assertEqual(done.status_code,200)
        cert=done.json()['certs'][0]
        self.client.post('/action',data=json.dumps({'action':'certificate_request','id':cert['id']}),content_type='application/json')
        self.client.post('/logout',data='{}',content_type='application/json')
        self.client.post('/login',data=json.dumps({'email':self.owner['email'],'password':'OwnerTesting!23'}),content_type='application/json')
        self.assertEqual(self.client.post('/action',data=json.dumps({'action':'certificate_approve','id':cert['id']}),content_type='application/json').status_code,200)
        self.client.post('/logout',data='{}',content_type='application/json')
        self.client.post('/login',data=json.dumps({'email':self.student['email'],'password':'StudentTest!23'}),content_type='application/json')
        self.assertEqual(self.client.get('/certificate/'+cert['id']).status_code,200)
