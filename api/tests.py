import hashlib, json, secrets
import pyotp
TEST_MFA="JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
from unittest import skipUnless
from concurrent.futures import ThreadPoolExecutor
from django.db import close_old_connections, connections, connection
from django.test import TestCase, TransactionTestCase, Client
from django.test import override_settings
from django.core import mail
from django.core.management import call_command
from .models import Workspace

def pw(value):
    salt=secrets.token_hex(16)
    return salt+':'+hashlib.scrypt(value.encode(),salt=salt.encode(),n=16384,r=8,p=1,dklen=32).hex()

class AtlasApiTests(TestCase):
    def setUp(self):
        self.owner={'id':'owner-1','name':'Owner','email':'owner@example.test','password':pw('OwnerTesting!23'),'role':'owner','active':True,'permissions':[],'mfaSecret':TEST_MFA}
        self.student={'id':'student-1','name':'Student','email':'student@example.test','password':pw('StudentTest!23'),'role':'student','active':True,'permissions':[]}
        self.course={'id':'course-1','title':'Pilot','version':1,'published':True,'lessons':[{'id':'lesson-1','title':'Welcome','type':'Reading','text':'Text'}],'modules':[]}
        Workspace.objects.create(key='default',payload={'users':[self.owner,self.student],'courses':[self.course],'enrollments':[],'history':[],'bank':[],'paths':[],'tickets':[],'alerts':[],'rules':[],'certs':[],'jobs':[],'events':[],'audit':[],'settings':{'brand':'Atlas'}})
        self.client=Client(HTTP_X_ATLAS='1')
    def action(self, action, **values):
        return self.client.post('/action',data=json.dumps({'action':action,**values}),content_type='application/json')
    def owner_login(self):
        return self.client.post('/login',data=json.dumps({'email':self.owner['email'],'password':'OwnerTesting!23','otp':pyotp.TOTP(TEST_MFA).now()}),content_type='application/json')

    def test_required_authenticator_setup_and_admin_permissions(self):
        d=Workspace.objects.get(pk='default').payload
        d['users'][0].pop('mfaSecret')
        Workspace.objects.filter(pk='default').update(payload=d)
        r=self.client.post('/login',data=json.dumps({'email':self.owner['email'],'password':'OwnerTesting!23'}),content_type='application/json')
        self.assertEqual(r.json()['onboarding'],'authenticator')
        self.assertNotIn('courses',r.json())
        self.assertEqual(self.action('read').status_code,403)
        setup=self.action('mfa_start').json()
        self.assertTrue(setup['security']['qr'].startswith('data:image/svg+xml;base64,'))
        secret=setup['security']['setupSecret']
        self.assertEqual(self.action('mfa_enable',code='invalid').status_code,400)
        self.assertEqual(self.action('mfa_enable',code=pyotp.TOTP(secret).now()).status_code,200)
        self.assertEqual(self.action('mfa_disable',code=pyotp.TOTP(secret).now()).status_code,400)
        created=self.action('admin',name='Manager',email='manager@example.test',password='TemporaryAdmin!23',permissions=['Students','Owner'])
        self.assertEqual(created.status_code,200,created.content)
        manager=next(x for x in created.json()['users'] if x['email']=='manager@example.test')
        self.assertEqual(manager['permissions'],['Students'])
        self.client.post('/logout',data='{}',content_type='application/json')
        self.assertEqual(self.client.post('/login',data=json.dumps({'email':self.owner['email'],'password':'OwnerTesting!23'}),content_type='application/json').status_code,401)
        self.assertEqual(self.client.post('/login',data=json.dumps({'email':self.owner['email'],'password':'OwnerTesting!23','otp':pyotp.TOTP(secret).now()}),content_type='application/json').status_code,200)

    @override_settings(EMAIL_HOST='smtp.example.test',EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend',DEFAULT_FROM_EMAIL='atlas@example.test')
    def test_create_enroll_credentials_and_required_password_change(self):
        self.owner_login()
        result=self.action('create_enroll',name='New Learner',email='new@example.test',password='StudentTemp!23',courseId=self.course['id'])
        self.assertEqual(result.status_code,200,result.content)
        self.assertNotIn('mailQueue',result.json())
        new=next(x for x in result.json()['users'] if x['email']=='new@example.test')
        self.assertTrue(new['mustChangePassword'])
        self.assertTrue(any(x['u']==new['id'] for x in result.json()['enrollments']))
        d=Workspace.objects.get(pk='default').payload
        self.assertNotIn('StudentTemp!23',json.dumps(d))
        call_command('process_atlas_mail')
        self.assertTrue(any('StudentTemp!23' in x.body and 'new@example.test' in x.to for x in mail.outbox))
        self.client.post('/logout',data='{}',content_type='application/json')
        result=self.client.post('/login',data=json.dumps({'email':'new@example.test','password':'StudentTemp!23'}),content_type='application/json')
        self.assertEqual(result.json()['onboarding'],'password')
        self.assertEqual(self.action('read').status_code,403)
        self.assertEqual(self.action('password',old='StudentTemp!23',password='StudentTemp!23').status_code,400)
        result=self.action('password',old='StudentTemp!23',password='StudentPermanent!23')
        self.assertEqual(result.status_code,200,result.content)
        self.assertNotIn('onboarding',result.json())
        self.assertNotIn('mailQueue',result.json())
        self.assertEqual(len(result.json()['enrollments']),1)
        self.assertEqual(self.action('admin',name='Bad',email='bad@example.test',password='BadPassword!23').status_code,400)

    def test_restricted_course_hides_content_and_blocks_tick(self):
        self.owner_login()
        result=self.action('assign',users=[self.student['id']],courses=[self.course['id']],start='2099-01-01')
        eid=result.json()['enrollments'][0]['id']
        self.client.post('/logout',data='{}',content_type='application/json')
        self.client.post('/login',data=json.dumps({'email':self.student['email'],'password':'StudentTest!23'}),content_type='application/json')
        state=self.client.get('/state').json()
        self.assertFalse(state['enrollments'][0]['allowed'])
        self.assertNotIn('text',state['courses'][0]['lessons'][0])
        self.assertEqual(self.action('tick',id=eid,l='lesson-1').status_code,400)
        self.assertEqual(self.action('complete',id=eid,l='lesson-1').status_code,400)

    def test_login_and_role_filtered_state(self):
        r=self.client.post('/login',data=json.dumps({'email':self.student['email'],'password':'StudentTest!23'}),content_type='application/json')
        self.assertEqual(r.status_code,200)
        self.assertNotIn('password',r.json()['users'][0])
        self.assertEqual(r.json()['users'][0]['id'],self.student['id'])
        self.assertEqual(self.client.get('/state').status_code,200)
    def test_student_state_hides_other_tickets_and_unassigned_paths(self):
        data=Workspace.objects.get(pk='default').payload
        data['tickets']=[{'id':'ticket-other','u':'other-student','subject':'Private support issue','messages':[]}]
        data['paths']=[{'id':'path-private','title':'Private path','courses':[self.course['id']]}]
        Workspace.objects.filter(pk='default').update(payload=data)
        self.client.post('/login',data=json.dumps({'email':self.student['email'],'password':'StudentTest!23'}),content_type='application/json')
        state=self.client.get('/state').json()
        self.assertEqual(state['tickets'],[])
        self.assertEqual(state['paths'],[])

    def test_new_course_assigns_ids_to_lessons(self):
        self.client.post('/login',data=json.dumps({'email':self.owner['email'],'password':'OwnerTesting!23','otp':pyotp.TOTP(TEST_MFA).now()}),content_type='application/json')
        course={'title':'New course','description':'Check','published':True,'pass':80,'limit':0,'renew':0,'modules':[{'title':'Module','lessons':[{'title':'Lesson','type':'Reading','text':'Content'}]}]}
        response=self.client.post('/action',data=json.dumps({'action':'course',**course}),content_type='application/json')
        self.assertEqual(response.status_code,200,response.content)
        lessons=response.json()['courses'][-1]['lessons']
        self.assertEqual(len(lessons),1)
        self.assertTrue(lessons[0]['id'])
    def test_legacy_lessons_receive_stable_ids_for_student_routes(self):
        data=Workspace.objects.get(pk='default').payload
        data['courses'][0]['lessons'][0].pop('id')
        data['courses'][0]['modules']=[{'title':'Basics','lessons':[{'title':'Welcome','type':'Reading','text':'Text'}]}]
        Workspace.objects.filter(pk='default').update(payload=data)
        self.client.post('/login',data=json.dumps({'email':self.owner['email'],'password':'OwnerTesting!23','otp':pyotp.TOTP(TEST_MFA).now()}),content_type='application/json')
        assigned=self.client.post('/action',data=json.dumps({'action':'assign','users':[self.student['id']],'courses':[self.course['id']]}),content_type='application/json').json()
        lesson_id=assigned['courses'][0]['lessons'][0]['id']
        self.assertTrue(lesson_id)
        self.assertEqual(assigned['courses'][0]['modules'][0]['lessons'][0]['id'],lesson_id)
        enrollment=assigned['enrollments'][0]['id']
        self.client.post('/logout',data='{}',content_type='application/json')
        self.client.post('/login',data=json.dumps({'email':self.student['email'],'password':'StudentTest!23'}),content_type='application/json')
        self.assertEqual(self.client.get('/state').json()['courses'][0]['lessons'][0]['id'],lesson_id)
        self.assertEqual(self.client.post('/action',data=json.dumps({'action':'complete','id':enrollment,'l':lesson_id}),content_type='application/json').status_code,200)
    def test_course_updates_refresh_active_student_content_by_default(self):
        lessons=[{'id':'lesson-a','title':'First','module':'Basics','type':'Reading','text':'Original first lesson'},{'id':'lesson-b','title':'Second','module':'Basics','type':'Reading','text':'Second lesson'}]
        data=Workspace.objects.get(pk='default').payload
        data['courses'][0].update(description='Original description',sequence=True,modules=[{'id':'module-1','title':'Basics','description':'','lessons':lessons}],lessons=lessons)
        Workspace.objects.filter(pk='default').update(payload=data)
        self.client.post('/login',data=json.dumps({'email':self.owner['email'],'password':'OwnerTesting!23','otp':pyotp.TOTP(TEST_MFA).now()}),content_type='application/json')
        assigned=self.client.post('/action',data=json.dumps({'action':'assign','users':[self.student['id']],'courses':[self.course['id']]}),content_type='application/json').json()
        enrollment=assigned['enrollments'][0]['id']
        self.client.post('/logout',data='{}',content_type='application/json')
        self.client.post('/login',data=json.dumps({'email':self.student['email'],'password':'StudentTest!23'}),content_type='application/json')
        self.assertEqual(self.client.post('/action',data=json.dumps({'action':'complete','id':enrollment,'l':'lesson-a'}),content_type='application/json').status_code,200)
        self.client.post('/logout',data='{}',content_type='application/json')
        self.client.post('/login',data=json.dumps({'email':self.owner['email'],'password':'OwnerTesting!23','otp':pyotp.TOTP(TEST_MFA).now()}),content_type='application/json')
        updated=[{**lessons[0],'text':'Updated first lesson'},lessons[1]]
        module={'id':'module-1','title':'Basics','description':'','lessons':updated}
        edit={'action':'course','id':self.course['id'],'version':1,'title':'Pilot','description':'Updated description','published':True,'pass':70,'limit':3,'renew':0,'sequence':True,'modules':[module],'lessons':updated}
        response=self.client.post('/action',data=json.dumps(edit),content_type='application/json')
        self.assertEqual(response.status_code,200,response.content)
        enrollment_row=next(e for e in response.json()['enrollments'] if e['id']==enrollment)
        self.assertEqual(enrollment_row['version'],2)
        self.client.post('/logout',data='{}',content_type='application/json')
        self.client.post('/login',data=json.dumps({'email':self.student['email'],'password':'StudentTest!23'}),content_type='application/json')
        state=self.client.get('/state').json()
        self.assertEqual(state['courses'][0]['description'],'Updated description')
        self.assertEqual(state['courses'][0]['lessons'][0]['text'],'Updated first lesson')
        self.assertEqual(state['enrollments'][0]['done'],['lesson-a'])
        self.assertFalse(state['enrollments'][0]['completed'])
    def test_completed_enrollment_gets_course_edits_and_keeps_matching_completions(self):
        lesson={'id':'lesson-a','title':'First','module':'Basics','type':'Reading','text':'Lesson content'}
        data=Workspace.objects.get(pk='default').payload
        data['courses'][0].update(description='Original description',modules=[{'id':'module-1','title':'Basics','description':'','lessons':[lesson]}],lessons=[lesson])
        Workspace.objects.filter(pk='default').update(payload=data)
        self.client.post('/login',data=json.dumps({'email':self.owner['email'],'password':'OwnerTesting!23','otp':pyotp.TOTP(TEST_MFA).now()}),content_type='application/json')
        assigned=self.client.post('/action',data=json.dumps({'action':'assign','users':[self.student['id']],'courses':[self.course['id']]}),content_type='application/json').json()
        enrollment=assigned['enrollments'][0]['id']
        self.client.post('/logout',data='{}',content_type='application/json')
        self.client.post('/login',data=json.dumps({'email':self.student['email'],'password':'StudentTest!23'}),content_type='application/json')
        self.assertEqual(self.client.post('/action',data=json.dumps({'action':'complete','id':enrollment,'l':'lesson-a'}),content_type='application/json').status_code,200)
        self.client.post('/logout',data='{}',content_type='application/json')
        self.client.post('/login',data=json.dumps({'email':self.owner['email'],'password':'OwnerTesting!23','otp':pyotp.TOTP(TEST_MFA).now()}),content_type='application/json')
        updated_lesson={**lesson,'text':'Updated lesson content'}
        edit={'action':'course','id':self.course['id'],'version':1,'title':'Pilot','description':'New course overview','published':True,'pass':70,'limit':3,'renew':0,'sequence':True,'modules':[{'id':'module-1','title':'Basics','description':'','lessons':[updated_lesson]}],'lessons':[updated_lesson]}
        updated=self.client.post('/action',data=json.dumps(edit),content_type='application/json')
        self.assertEqual(updated.status_code,200,updated.content)
        row=next(e for e in updated.json()['enrollments'] if e['id']==enrollment)
        self.assertEqual(row['version'],2)
        self.assertTrue(row['completed'])
        self.client.post('/logout',data='{}',content_type='application/json')
        self.client.post('/login',data=json.dumps({'email':self.student['email'],'password':'StudentTest!23'}),content_type='application/json')
        state=self.client.get('/state').json()
        self.assertEqual(state['courses'][0]['description'],'New course overview')
        self.assertEqual(state['courses'][0]['lessons'][0]['text'],'Updated lesson content')
        self.assertTrue(state['enrollments'][0]['completed'])
    def test_student_cannot_toggle_users_and_owner_can_enroll(self):
        self.client.post('/login',data=json.dumps({'email':self.student['email'],'password':'StudentTest!23'}),content_type='application/json')
        denied=self.client.post('/action',data=json.dumps({'action':'toggle','id':self.student['id']}),content_type='application/json',HTTP_X_ATLAS='1')
        self.assertEqual(denied.status_code,400)
        self.client.post('/logout',data='{}',content_type='application/json')
        self.client.post('/login',data=json.dumps({'email':self.owner['email'],'password':'OwnerTesting!23','otp':pyotp.TOTP(TEST_MFA).now()}),content_type='application/json')
        ok=self.client.post('/action',data=json.dumps({'action':'assign','users':[self.student['id']],'courses':[self.course['id']]}),content_type='application/json',HTTP_X_ATLAS='1')
        self.assertEqual(ok.status_code,200)
        self.assertEqual(len(ok.json()['enrollments']),1)
        bad=self.client.post('/action',data=json.dumps({'action':'assign','users':[self.student['id']],'courses':[self.course['id']],'start':'2026-02-31'}),content_type='application/json')
        self.assertEqual(bad.status_code,400)

    def test_quiz_completion_certificate_approval_and_download(self):
        payload=Workspace.objects.get(pk='default').payload
        payload['courses'][0]['lessons']=[{'id':'quiz-1','title':'Check','type':'Quiz','questions':[{'title':'One plus one?','options':['2','3'],'answer':0,'explanation':'Two'}]}]
        Workspace.objects.filter(pk='default').update(payload=payload)
        self.client.post('/login',data=json.dumps({'email':self.owner['email'],'password':'OwnerTesting!23','otp':pyotp.TOTP(TEST_MFA).now()}),content_type='application/json')
        assigned=self.client.post('/action',data=json.dumps({'action':'assign','users':[self.student['id']],'courses':[self.course['id']]}),content_type='application/json').json()
        enrollment=assigned['enrollments'][0]['id']
        self.client.post('/logout',data='{}',content_type='application/json')
        self.client.post('/login',data=json.dumps({'email':self.student['email'],'password':'StudentTest!23'}),content_type='application/json')
        done=self.client.post('/action',data=json.dumps({'action':'complete','id':enrollment,'l':'quiz-1','answers':[0]}),content_type='application/json')
        self.assertEqual(done.status_code,200)
        payload=Workspace.objects.get(pk='default').payload
        self.assertTrue(any(a.get('u')==self.owner['id'] and 'Student has completed Pilot.' in a.get('text','') for a in payload['alerts']))
        cert=done.json()['certs'][0]
        self.assertEqual(cert['status'],'requested')
        self.assertEqual(self.client.get('/certificate/'+cert['id']).status_code,403)
        self.client.post('/logout',data='{}',content_type='application/json')
        self.client.post('/login',data=json.dumps({'email':self.owner['email'],'password':'OwnerTesting!23','otp':pyotp.TOTP(TEST_MFA).now()}),content_type='application/json')
        self.assertEqual(self.client.post('/action',data=json.dumps({'action':'certificate_approve','id':cert['id']}),content_type='application/json').status_code,200)
        self.client.post('/logout',data='{}',content_type='application/json')
        self.client.post('/login',data=json.dumps({'email':self.student['email'],'password':'StudentTest!23'}),content_type='application/json')
        self.assertEqual(self.client.get('/certificate/'+cert['id']).status_code,200)

    def test_non_quiz_course_completion_notifies_admin_once(self):
        payload=Workspace.objects.get(pk='default').payload
        lessons=[{'id':'read-1','title':'First','type':'Reading','text':'First lesson'},{'id':'read-2','title':'Last','type':'Reading','text':'Last lesson'}]
        payload['courses'][0].update(lessons=lessons,modules=[{'id':'module-1','title':'Basics','description':'','lessons':lessons}],sequence=True)
        Workspace.objects.filter(pk='default').update(payload=payload)
        self.client.post('/login',data=json.dumps({'email':self.owner['email'],'password':'OwnerTesting!23','otp':pyotp.TOTP(TEST_MFA).now()}),content_type='application/json')
        assigned=self.client.post('/action',data=json.dumps({'action':'assign','users':[self.student['id']],'courses':[self.course['id']]}),content_type='application/json').json()
        enrollment=assigned['enrollments'][0]['id']
        self.client.post('/logout',data='{}',content_type='application/json')
        self.client.post('/login',data=json.dumps({'email':self.student['email'],'password':'StudentTest!23'}),content_type='application/json')
        first=self.client.post('/action',data=json.dumps({'action':'complete','id':enrollment,'l':'read-1'}),content_type='application/json')
        self.assertEqual(first.status_code,200)
        self.assertFalse(any('Student has completed Pilot.' in a.get('text','') for a in Workspace.objects.get(pk='default').payload['alerts']))
        final=self.client.post('/action',data=json.dumps({'action':'complete','id':enrollment,'l':'read-2'}),content_type='application/json')
        self.assertEqual(final.status_code,200)
        repeat=self.client.post('/action',data=json.dumps({'action':'complete','id':enrollment,'l':'read-2'}),content_type='application/json')
        self.assertEqual(repeat.status_code,200)
        alerts=[a for a in Workspace.objects.get(pk='default').payload['alerts'] if a.get('u')==self.owner['id'] and 'Student has completed Pilot.' in a.get('text','')]
        self.assertEqual(len(alerts),1)

    def test_sequence_locks_later_lessons_until_previous_completion(self):
        payload=Workspace.objects.get(pk='default').payload
        lessons=[{'id':'lesson-1','title':'First','module':'Basics','type':'Reading','text':'First text'},{'id':'lesson-2','title':'Second','module':'Basics','type':'Reading','text':'Secret later text'}]
        payload['courses'][0].update(sequence=True,lessons=lessons,modules=[{'id':'module-1','title':'Basics','description':'','lessons':lessons}])
        Workspace.objects.filter(pk='default').update(payload=payload)
        self.client.post('/login',data=json.dumps({'email':self.owner['email'],'password':'OwnerTesting!23','otp':pyotp.TOTP(TEST_MFA).now()}),content_type='application/json')
        assigned=self.client.post('/action',data=json.dumps({'action':'assign','users':[self.student['id']],'courses':[self.course['id']]}),content_type='application/json').json()
        enrollment=assigned['enrollments'][0]['id']
        self.client.post('/logout',data='{}',content_type='application/json')
        self.client.post('/login',data=json.dumps({'email':self.student['email'],'password':'StudentTest!23'}),content_type='application/json')
        state=self.client.get('/state').json(); second=next(x for x in state['courses'][0]['lessons'] if x['id']=='lesson-2')
        self.assertTrue(second['locked']); self.assertNotIn('text',second)
        denied=self.client.post('/action',data=json.dumps({'action':'complete','id':enrollment,'l':'lesson-2'}),content_type='application/json')
        self.assertEqual(denied.status_code,400)

    @override_settings(EMAIL_HOST='smtp.example.test',EMAIL_BACKEND='django.core.mail.backends.locmem.EmailBackend',DEFAULT_FROM_EMAIL='atlas@example.test')
    def test_smtp_queue_worker_sends_and_removes_success(self):
        data=Workspace.objects.get(pk='default').payload
        data['mailQueue']=[{'id':'mail-1','to':'student@example.test','subject':'Atlas update','text':'Course assigned','attempts':0,'next':0}]
        Workspace.objects.filter(pk='default').update(payload=data)
        call_command('process_atlas_mail')
        self.assertEqual(len(mail.outbox),1)
        self.assertEqual(mail.outbox[0].to,['student@example.test'])
        self.assertEqual(Workspace.objects.get(pk='default').payload['mailQueue'],[])

@skipUnless(connection.vendor=='postgresql','PostgreSQL concurrency check runs in CI and on the production database.')
class ConcurrentApiTests(TransactionTestCase):
    reset_sequences=True
    def setUp(self):
        salt=secrets.token_hex(16); password='AtlasOwnerTesting!23'; digest=hashlib.scrypt(password.encode(),salt=salt.encode(),n=16384,r=8,p=1,dklen=32).hex()
        self.password=password
        Workspace.objects.create(key='default',payload={'users':[{'id':'owner-load','name':'Owner','email':'owner-load@example.test','password':salt+':'+digest,'role':'owner','active':True,'permissions':[],'mfaSecret':TEST_MFA}],'courses':[],'history':[],'bank':[],'enrollments':[],'paths':[],'tickets':[],'alerts':[],'rules':[],'certs':[],'jobs':[],'events':[],'audit':[],'settings':{'brand':'Atlas'}})
    def test_one_hundred_concurrent_sessions_can_read_and_write(self):
        def request_once(_):
            close_old_connections(); client=Client(HTTP_X_ATLAS='1')
            try:
                login=client.post('/login',data=json.dumps({'email':'owner-load@example.test','password':self.password,'otp':pyotp.TOTP(TEST_MFA).now()}),content_type='application/json')
                if login.status_code!=200: return login.status_code
                return client.post('/action',data=json.dumps({'action':'read'}),content_type='application/json').status_code
            finally: connections.close_all()
        with ThreadPoolExecutor(max_workers=100) as pool: statuses=list(pool.map(request_once,range(100)))
        self.assertEqual(statuses,[200]*100)

