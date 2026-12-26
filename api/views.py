import copy, hashlib, hmac, json, os, secrets, uuid, time
import csv, io
import base64
import re
from datetime import date
from django.db import transaction
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST
from django.views.decorators.cache import never_cache
from .models import Workspace, UploadedAsset
from .onboarding import RIGHTS, pending, security, queue_credentials, cancel_credentials
from django.conf import settings
from django.core.cache import cache
from django.core.validators import validate_email
from django.core.exceptions import ValidationError

def err(message, status=400): return JsonResponse({'error':message},status=status)
def can(u,p): return u and (u.get('role')=='owner' or (u.get('role')=='admin' and p in u.get('permissions',[])))
def notify(data,user,text,attachment=None):
    if not user or not user.get('active'): return
    data.setdefault('alerts',[]).append({'id':str(uuid.uuid4()),'u':user['id'],'text':text,'read':False,'at':int(time.time()*1000)})
    if settings.EMAIL_HOST:
        data.setdefault('mailQueue',[]).append({'id':str(uuid.uuid4()),'to':user['email'],'subject':data.get('settings',{}).get('brand','Atlas')+' learning update','text':text,'attachment':attachment or '', 'attempts':0,'next':int(time.time()*1000)})
def revoke_sessions(user_id,keep_key=None):
    from django.contrib.sessions.models import Session
    from django.contrib.sessions.backends.db import SessionStore
    from django.utils import timezone
    for row in Session.objects.filter(expire_date__gt=timezone.now()):
        if row.session_key!=keep_key and SessionStore(session_key=row.session_key).load().get('atlas_user')==user_id: row.delete()
def normalize_legacy_lesson_ids(data):
    for course in data.get('courses',[])+data.get('history',[]):
        course_id=course.get('id',''); version=course.get('version',1)
        lessons=course.get('lessons',[])
        for index,lesson in enumerate(lessons):
            lesson['id']=str(lesson.get('id') or uuid.uuid5(uuid.NAMESPACE_URL,f'atlas:{course_id}:{version}:lesson:{index}:{lesson.get("title","")}'))
        linked=set()
        for module in course.get('modules',[]):
            for lesson in module.get('lessons',[]):
                if lesson.get('id'): continue
                match=next((item for item in lessons if item['id'] not in linked and item.get('title')==lesson.get('title') and (not item.get('module') or item.get('module')==module.get('title'))),None)
                if not match: match=next((item for item in lessons if item['id'] not in linked and item.get('title')==lesson.get('title')),None)
                if match: lesson['id']=match['id']; linked.add(match['id'])
                else: lesson['id']=str(uuid.uuid5(uuid.NAMESPACE_URL,f'atlas:{course_id}:{version}:module:{module.get("id",module.get("title",""))}:lesson:{lesson.get("title","")}'))
def get_user(data, request, allow_pending=False):
    ident=request.session.get('atlas_user')
    return next((x for x in data.get('users',[]) if x.get('id')==ident and x.get('active') and (allow_pending or not pending(x))),None)
def safe_view(data,u):
    data=copy.deepcopy(data); normalize_legacy_lesson_ids(data)
    public_user=lambda x: {**{k:v for k,v in x.items() if k not in ('password','mfaSecret','mfaPending','mfaRecoveryHashes','resetTokenHash','resetTokenExpires')},'mfaEnabled':bool(x.get('mfaSecret')),'mfaPending':bool(x.get('mfaPending')),'recoveryCodesLeft':len(x.get('mfaRecoveryHashes',[]))}
    brand=data.get('settings',{}).get('brand','Atlas')
    if pending(u):
        return {'me':u['id'],'users':[public_user(u)],'onboarding':pending(u),'security':security(u,brand),'settings':{'brand':brand}}
    out={k:copy.deepcopy(data.get(k,[])) for k in ('courses','history','bank','enrollments','paths','tickets','alerts','rules','certs','jobs','events','audit')}
    out.update(me=u['id'],settings=copy.deepcopy(data.get('settings',{})),rights=list(RIGHTS))
    staff=u.get('role')!='student'; manage=can(u,'Students'); reports=can(u,'Reports'); edit=can(u,'Courses')
    out['rules']=out['rules'] if can(u,'Communications') else []
    out['jobs']=[j for j in out['jobs'] if reports and j.get('u')==u['id']]
    for j in out['jobs']: j.pop('snapshot',None)
    out['users']=[{**{k:v for k,v in x.items() if k not in ('password','mfaSecret','mfaPending','mfaRecoveryHashes','resetTokenHash','resetTokenExpires')},'mfaEnabled':bool(x.get('mfaSecret')),'mfaPending':bool(x.get('mfaPending')),'recoveryCodesLeft':len(x.get('mfaRecoveryHashes',[]))} for x in data.get('users',[]) if manage or reports or can(u,'Support') or u.get('role')=='owner' or x['id']==u['id']]
    assigned=[e for e in data.get('enrollments',[]) if manage or reports or e.get('u')==u['id']]
    out['courses']=[c for c in data.get('courses',[]) if staff or any(e.get('c')==c.get('id') for e in assigned)]
    out['history']=[c for c in data.get('history',[]) if edit or any(e.get('c')==c.get('id') and e.get('version')==c.get('version') for e in assigned)]
    out['enrollments']=[{**e,'notes':e.get('notes',{}) if e.get('u')==u['id'] else {}} for e in data.get('enrollments',[]) if manage or reports or e.get('u')==u['id']]
    for e in out['enrollments']:
        c=next((c for c in out['courses']+out['history'] if c.get('id')==e.get('c') and c.get('version',1)==e.get('version',1)),None)
        today=time.strftime('%Y-%m-%d',time.gmtime())
        e['allowed']=bool(e.get('active',True) and (not e.get('start') or e['start']<=today) and (not e.get('expiry') or e['expiry']>=today) and c and any(x.get('id')==e.get('c') and x.get('published') for x in data.get('courses',[])))
        e['completed']=bool(c and c.get('lessons') and all(x.get('id') in e.get('done',[]) for x in c['lessons']))
    visible={e.get('c') for e in out['enrollments']}
    out['courses']=[c for c in out['courses'] if staff or c.get('id') in visible]
    if not staff:
        out['paths']=[{**p,'courses':[cid for cid in p.get('courses',[]) if cid in visible]} for p in out.get('paths',[]) if any(cid in visible for cid in p.get('courses',[]))]
    if not edit:
        for c in out['courses']+out['history']:
            enrollment=next((e for e in out['enrollments'] if e.get('c')==c.get('id') and e.get('version',1)==c.get('version',1) and e.get('allowed') and e.get('u')==u['id']),None)
            for index,lesson in enumerate(c.get('lessons',[])):
                if not enrollment or (c.get('sequence') and any(prev.get('id') not in enrollment.get('done',[]) for prev in c['lessons'][:index])):
                    c['lessons'][index]={k:lesson.get(k) for k in ('id','title','module','type')}; c['lessons'][index]['locked']=True; continue
                for key in ('answer','explanation'):
                    lesson.pop(key,None)
                for q in lesson.get('questions',[]): q.pop('answer',None); q.pop('explanation',None)
            for module in c.get('modules',[]):
                module['lessons']=[next((x for x in c['lessons'] if x.get('id')==lesson.get('id')),{'id':lesson.get('id'),'title':lesson.get('title'),'type':lesson.get('type'),'locked':True}) for lesson in module.get('lessons',[])]
    out['bank']=data.get('bank',[]) if edit else []
    out['certs']=[c for c in data.get('certs',[]) if manage or reports or c.get('u')==u['id']]
    for cert in out['certs']:
        if cert.get('status')=='eligible': cert['status']='requested'
    out['tickets']=[t for t in data.get('tickets',[]) if can(u,'Support') or t.get('u')==u['id']]
    out['alerts']=[a for a in data.get('alerts',[]) if a.get('u')==u['id']][-100:][::-1]
    out['audit']=data.get('audit',[]) if reports else []
    out['security']=security(u,brand)
    out['mailQueue']=[{k:m.get(k) for k in ('id','to','subject','attempts','next','lastError')} for m in data.get('mailQueue',[])][-100:][::-1] if can(u,'Communications') else []
    out['mail']=bool(settings.EMAIL_HOST)
    return out
@require_GET
def health(request): return JsonResponse({'ok':True,'service':'atlas-django-api'})
@csrf_exempt
@require_POST
@never_cache
def login_view(request):
    if request.headers.get('X-Atlas')!='1': return err('Forbidden',403)
    try: b=json.loads(request.body); w=Workspace.objects.get(pk='default')
    except Exception: return err('Workspace is not initialized',503)
    email=str(b.get('email','')).strip().lower()
    throttle='atlas-login:'+hashlib.sha256((email+'|'+request.META.get('REMOTE_ADDR','')).encode()).hexdigest()
    if cache.get(throttle,0)>=10: return err('Too many sign-in attempts. Try again later.',429)
    def failed(message):
        if cache.add(throttle,1,300) is False:
            try: cache.incr(throttle)
            except ValueError: cache.set(throttle,1,300)
        return err(message,401)
    if len(str(b.get('password','')))>200: return failed('Invalid credentials or disabled account')
    u=next((x for x in w.payload.get('users',[]) if x.get('email')==email and x.get('active')),None)
    try:
        salt,digest=u['password'].split(':',1); got=hashlib.scrypt(str(b.get('password','')).encode(),salt=salt.encode(),n=16384,r=8,p=1,dklen=32).hex(); ok=hmac.compare_digest(got,digest)
    except Exception: ok=False
    if not ok: return failed('Invalid credentials or disabled account')
    if u.get('mfaSecret'):
        import pyotp
        otp=str(b.get('otp','')).strip().upper()
        if not pyotp.TOTP(u['mfaSecret']).verify(otp,valid_window=1):
            matched_idx=-1
            for idx,hashed in enumerate(u.get('mfaRecoveryHashes',[])):
                try:
                    rsalt,rdigest=hashed.split(':',1)
                    rgot=hashlib.scrypt(otp.encode(),salt=rsalt.encode(),n=16384,r=8,p=1,dklen=32).hex()
                    if hmac.compare_digest(rgot,rdigest):
                        matched_idx=idx
                        break
                except Exception:
                    pass
            if matched_idx<0:
                return failed('Authenticator or recovery code required or invalid')
            with transaction.atomic():
                w_lock=Workspace.objects.select_for_update().get(pk='default')
                u_lock=next((x for x in w_lock.payload.get('users',[]) if x.get('id')==u['id']),None)
                if u_lock and matched_idx<len(u_lock.get('mfaRecoveryHashes',[])):
                    u_lock['mfaRecoveryHashes'].pop(matched_idx)
                    w_lock.save(update_fields=['payload'])
                    u=u_lock
    cache.delete(throttle)
    request.session.cycle_key(); request.session['atlas_user']=u['id']; request.session.set_expiry(43200); return JsonResponse(safe_view(w.payload,u))
@csrf_exempt
@require_POST
def logout_view(request):
    if request.headers.get('X-Atlas')!='1': return err('Forbidden',403)
    request.session.flush(); return JsonResponse({})
@require_GET
@never_cache
def state_view_api(request):
    try: data=Workspace.objects.get(pk='default').payload
    except Workspace.DoesNotExist: return JsonResponse({},status=401)
    u=get_user(data,request,allow_pending=True); return JsonResponse(safe_view(data,u)) if u else JsonResponse({})
@csrf_exempt
@require_POST
@never_cache
def action_view(request):
    if request.headers.get('X-Atlas')!='1': return err('Forbidden',403)
    try: b=json.loads(request.body)
    except Exception: return err('Invalid JSON')
    with transaction.atomic():
        try: w=Workspace.objects.select_for_update().get(pk='default')
        except Workspace.DoesNotExist: return err('Workspace is not initialized',503)
        d=w.payload; normalize_legacy_lesson_ids(d); u=get_user(d,request,allow_pending=True)
        if not u: return err('Please sign in again',401)
        a=b.get('action'); ident=b.get('id')
        gate=pending(u)
        if gate and a not in ({'mfa_start','mfa_enable'} if gate=='authenticator' else {'password'}):
            return err('First-time setup is required',403)
        try:
            if a in ('student','admin','import','create_enroll','bulk_enroll'):
                if a=='admin' and u.get('role')!='owner': raise ValueError('Access denied')
                if not can(u,'Students'): raise ValueError('Access denied')
                if a in ('create_enroll','bulk_enroll'):
                    c=next((x for x in d['courses'] if x['id']==b.get('courseId') and x.get('published')),None)
                    if not c: raise ValueError('Select a published course')
                if a=='bulk_enroll':
                    if b.get('xlsx'):
                        import openpyxl
                        raw=base64.b64decode(str(b['xlsx']))
                        wb=openpyxl.load_workbook(io.BytesIO(raw),read_only=True,data_only=True)
                        sheet=wb.active
                        values=list(sheet.iter_rows(values_only=True))
                        wb.close()
                        if len(values)<2: raise ValueError('Excel sheet needs a header row and at least one student row')
                        headers=[str(h or '').strip().lower() for h in values[0]]
                        rows=[{headers[i]:('' if cell is None else str(cell).strip()) for i,cell in enumerate(r) if i<len(headers) and headers[i]} for r in values[1:] if any(cell is not None and str(cell).strip() for cell in r)]
                    else:
                        rows=list(csv.DictReader(io.StringIO(str(b.get('csv','')).lstrip('\ufeff'))))
                else:
                    rows=list(csv.DictReader(io.StringIO(str(b['csv']).lstrip('\ufeff')))) if a=='import' else [b]
                if not rows or len(rows)>200: raise ValueError('Use 1–200 rows')
                if a=='bulk_enroll':
                    created=0; existing_enrolled=0; already_enrolled=0; errors=[]
                    for idx,row in enumerate(rows,start=2):
                        row={(str(k or '').strip().lower()):v for k,v in row.items()}
                        email=str(row.get('email','')).strip().lower(); password=str(row.get('password','')); name=str(row.get('name','')).strip()
                        try:
                            validate_email(email)
                        except ValidationError:
                            errors.append({'row':idx,'email':email,'reason':'Invalid email address'}); continue
                        existing=next((x for x in d['users'] if x['email']==email),None)
                        if existing:
                            if existing.get('role')!='student' or not existing.get('active'):
                                errors.append({'row':idx,'email':email,'reason':'Not an active student account'}); continue
                            student=existing
                            is_new=False
                        else:
                            if not name:
                                errors.append({'row':idx,'email':email,'reason':'Missing name'}); continue
                            if not 10<=len(password)<=200:
                                errors.append({'row':idx,'email':email,'reason':'Password must be 10–200 characters'}); continue
                            salt=secrets.token_hex(16); digest=hashlib.scrypt(password.encode(),salt=salt.encode(),n=16384,r=8,p=1,dklen=32).hex()
                            student={'id':str(uuid.uuid4()),'name':name,'email':email,'password':salt+':'+digest,'role':'student','group':str(row.get('group','') or ''),'active':True,'permissions':[],'last':0,'mustChangePassword':True}
                            d['users'].append(student)
                            queue_credentials(d,student,password)
                            notify(d,student,'Welcome to '+d.get('settings',{}).get('brand','Atlas')+'. Your account is ready.')
                            created+=1
                            is_new=True
                        if not any(e.get('u')==student['id'] and e.get('c')==c['id'] for e in d['enrollments']):
                            d['enrollments'].append({'id':str(uuid.uuid4()),'u':student['id'],'c':c['id'],'version':c.get('version',1),'active':True,'start':str(b.get('start','') or ''),'due':str(b.get('due','') or ''),'expiry':str(b.get('expiry','') or ''),'done':[],'attempts':[],'notes':{},'logs':[],'seconds':0,'created':int(time.time()*1000)})
                            notify(d,student,'New course assigned: '+c.get('title',''))
                            if not is_new: existing_enrolled+=1
                        else:
                            already_enrolled+=1
                    w.payload=d; w.save(update_fields=['payload'])
                    out=safe_view(d,u); out['bulkResult']={'created':created,'existingEnrolled':existing_enrolled,'alreadyEnrolled':already_enrolled,'errors':errors}
                    return JsonResponse(out)
                for row in rows:
                    row={(str(k or '').strip().lower()):v for k,v in row.items()}
                    email=str(row.get('email','')).strip().lower(); password=str(row.get('password','')); name=str(row.get('name','')).strip()
                    try: validate_email(email)
                    except ValidationError: raise ValueError('Enter a valid email address: '+email)
                    old=next((x for x in d['users'] if x['id']==row.get('id')),None)
                    if not name or not email or any(x['email']==email and x is not old for x in d['users']): raise ValueError('Check name and unique email')
                    if old:
                        if a=='import' or old.get('role')!=a: raise ValueError('Invalid account update')
                        if old.get('email')!=email: cancel_credentials(d,old['id'])
                        old.update(name=name,email=email,group=row.get('group',''))
                        if password:
                            if not 10<=len(password)<=200: raise ValueError('Use 10–200 characters')
                            salt=secrets.token_hex(16); old['password']=salt+':'+hashlib.scrypt(password.encode(),salt=salt.encode(),n=16384,r=8,p=1,dklen=32).hex()
                            revoke_sessions(old['id'],request.session.session_key)
                            if old.get('role') in ('student','admin'):
                                old['mustChangePassword']=True
                                queue_credentials(d,old,password)
                        if a=='admin': old['permissions']=[p for p in row.get('permissions',[]) if p in ('Students','Courses','Reports','Support','Communications')]
                        continue
                    if not 10<=len(password)<=200: raise ValueError('Use 10–200 characters')
                    salt=secrets.token_hex(16); digest=hashlib.scrypt(password.encode(),salt=salt.encode(),n=16384,r=8,p=1,dklen=32).hex()
                    d['users'].append({'id':str(uuid.uuid4()),'name':name,'email':email,'password':salt+':'+digest,'role':'admin' if a=='admin' else 'student','group':row.get('group',''),'active':True,'permissions':[p for p in row.get('permissions',[]) if p in RIGHTS] if a=='admin' else [],'last':0,'mustChangePassword':True})
                    if a!='admin':
                        student=d['users'][-1]
                        queue_credentials(d,student,password)
                        notify(d,student,'Welcome to '+d.get('settings',{}).get('brand','Atlas')+'. Your account is ready.')
                        if a=='create_enroll':
                            d['enrollments'].append({'id':str(uuid.uuid4()),'u':student['id'],'c':c['id'],'version':c.get('version',1),'active':True,'start':'','due':'','expiry':'','done':[],'attempts':[],'notes':{},'logs':[],'seconds':0,'created':int(time.time()*1000)})
                            notify(d,student,'New course assigned: '+c.get('title',''))
            elif a=='toggle':
                x=next(x for x in d['users'] if x['id']==ident)
                if x.get('role')=='owner' or (x.get('role')=='student' and not can(u,'Students')) or (x.get('role')!='student' and u.get('role')!='owner'): raise ValueError('Access denied')
                x['active']=not x.get('active',True)
                if not x['active']:
                    revoke_sessions(x['id']); cancel_credentials(d,x['id'])
            elif a=='publish':
                if not can(u,'Courses'): raise ValueError('Access denied')
                x=next(x for x in d['courses'] if x['id']==ident); x['published']=not x.get('published',False)
            elif a=='course':
                if not can(u,'Courses'): raise ValueError('Access denied')
                c=b.get('course',b); c={**c,'id':c.get('id') or str(uuid.uuid4()),'version':int(c.get('version',1))}
                c['modules']=c.get('modules',[]); c['lessons']=c.get('lessons') or [l for m in c['modules'] for l in m.get('lessons',[])]
                if not str(c.get('title','')).strip() or not c['modules'] or len(c['modules'])>100 or len(c['lessons'])>1000: raise ValueError('Add course modules and lessons')
                seen_lesson_ids=set()
                for lesson in c['lessons']:
                    lesson['id']=str(lesson.get('id') or uuid.uuid4())
                    if lesson['id'] in seen_lesson_ids: raise ValueError('Duplicate lesson IDs')
                    seen_lesson_ids.add(lesson['id'])
                if not 1<=int(c.get('pass',0))<=100 or int(c.get('limit',-1))<0 or int(c.get('renew',-1))<0: raise ValueError('Check course details and lessons')
                for module in c['modules']:
                    if not str(module.get('title','')).strip() or not module.get('lessons'): raise ValueError('Every module needs a title and lesson')
                asset_names={x.file.name.rsplit('/',1)[-1] for x in UploadedAsset.objects.all()}
                if c.get('cover') and c['cover'] not in asset_names: raise ValueError('Upload the course cover before saving')
                for lesson in c['lessons']:
                    if lesson.get('type') not in ('Reading','Video','Resource','Quiz') or not str(lesson.get('title','')).strip(): raise ValueError('Invalid lesson format')
                    if lesson.get('type')=='Quiz':
                        for question in lesson.get('questions',[]):
                            options=question.get('options',[]); answer=question.get('answer')
                            if not question.get('title') or len(options)<2 or (isinstance(answer,list) and (not answer or len(set(answer))!=len(answer) or any(not isinstance(x,int) or x<0 or x>=len(options) for x in answer))) or (not isinstance(answer,list) and (not isinstance(answer,int) or answer<0 or answer>=len(options))): raise ValueError('Check question, options and correct answer')
                        if not lesson.get('questions'): raise ValueError('Add quiz questions')
                    elif not (str(lesson.get('text','')).strip() or lesson.get('file') or lesson.get('youtubeId') or lesson.get('resources')): raise ValueError('Add lesson text, upload a file or enter a YouTube video')
                    if lesson.get('file') and lesson['file'] not in asset_names: raise ValueError('Upload the lesson attachment before saving')
                    if len(lesson.get('resources',[]))>20 or any(x.get('file') not in asset_names for x in lesson.get('resources',[])): raise ValueError('Upload each lesson resource before saving')
                    if lesson.get('youtubeId') and not re.match(r'^(?:[A-Za-z0-9_-]{11}|https?://)',str(lesson['youtubeId'])): raise ValueError('Enter a valid YouTube URL or video ID')
                old=next((x for x in d['courses'] if x['id']==c['id']),None)
                if old:
                    mode=b.get('mode') or 'Update'
                    if mode not in ('Keep','Update','Restart'): raise ValueError('Invalid course update option')
                    prior=copy.deepcopy(old); d['history'].append(prior); updated={**c,'version':old.get('version',1)+1}; d['courses'][d['courses'].index(old)]=updated
                    for e in d['enrollments']:
                        if e.get('c')!=old['id']: continue
                        if mode=='Restart':
                            d.setdefault('archived',[]).append(copy.deepcopy(e)); e.update(version=updated['version'],created=int(time.time()*1000),done=[],attempts=[],notes={},logs=[],seconds=0,completed=None,updated=None,current=None,position={})
                        elif mode=='Update':
                            e['version']=updated['version']
                            e['done']=[lid for lid in e.get('done',[]) if any(l.get('id')==lid for l in updated['lessons'])]
                            e['attempts']=[x for x in e.get('attempts',[]) if any(l.get('id')==x.get('l') and l.get('type')=='Quiz' for l in updated['lessons'])]
                        if mode in ('Update','Restart'):
                            student=next((x for x in d['users'] if x['id']==e['u']),None)
                            notify(d,student,'Course updated: '+updated.get('title',''))
                else: d['courses'].append(c)
            elif a=='access':
                if not can(u,'Students'): raise ValueError('Access denied')
                e=next(x for x in d['enrollments'] if x['id']==ident)
                for key in ('start','due','expiry'):
                    value=b.get(key)
                    if value:
                        try:
                            if date.fromisoformat(value).isoformat()!=value: raise ValueError('Invalid date')
                        except (TypeError,ValueError): raise ValueError('Invalid date')
                start=b.get('start',e.get('start','')); due=b.get('due',e.get('due','')); expiry=b.get('expiry',e.get('expiry',''))
                if start and expiry and start>expiry: raise ValueError('End date must follow start date')
                if due and ((start and due<start) or (expiry and due>expiry)): raise ValueError('Deadline must fall within access dates')
                e.update({k:b[k] for k in ('active','start','due','expiry') if k in b})
            elif a=='assign':
                if not can(u,'Students'): raise ValueError('Access denied')
                for key in ('start','due','expiry'):
                    value=b.get(key)
                    if value:
                        try:
                            if date.fromisoformat(value).isoformat()!=value: raise ValueError('Invalid date')
                        except (TypeError,ValueError): raise ValueError('Invalid date')
                if b.get('start') and b.get('expiry') and b['start']>b['expiry']: raise ValueError('End date must follow start date')
                if b.get('due') and ((b.get('start') and b['due']<b['start']) or (b.get('expiry') and b['due']>b['expiry'])): raise ValueError('Deadline must fall within access dates')
                made=0
                for uid in b.get('users',[]):
                    for cid in b.get('courses',[]):
                        c=next(x for x in d['courses'] if x['id']==cid and x.get('published'))
                        student=next(x for x in d['users'] if x['id']==uid and x.get('role')=='student' and x.get('active'))
                        if not any(e['u']==uid and e['c']==cid and e.get('active') for e in d['enrollments']):
                            d['enrollments'].append({'id':str(uuid.uuid4()),'u':uid,'c':cid,'version':c.get('version',1),'active':True,'start':b.get('start',''),'due':b.get('due',''),'expiry':b.get('expiry',''),'done':[],'attempts':[],'notes':{},'logs':[],'seconds':0,'created':int(time.time()*1000)}); notify(d,next(x for x in d['users'] if x['id']==uid),'New course assigned: '+c.get('title','')); made+=1
                if not made: raise ValueError('No new enrollments')
            elif a in ('complete','tick'):
                e=next(x for x in d['enrollments'] if x['id']==ident and x['u']==u['id'] and u.get('role')=='student')
                c=next(x for x in d['courses']+d.get('history',[]) if x['id']==e['c'] and x.get('version',1)==e.get('version',1))
                current=next((x for x in d['courses'] if x['id']==e['c']),{})
                today=date.today().isoformat()
                if not current.get('published') or not e.get('active',True) or (e.get('start') and e['start']>today) or (e.get('expiry') and e['expiry']<today): raise ValueError('Course access is restricted')
                lesson=next(x for x in c.get('lessons',[]) if x['id']==b['l'])
                if c.get('sequence') and any(x['id'] not in e.get('done',[]) for x in c['lessons'][:c['lessons'].index(lesson)]): raise ValueError('Complete earlier lessons first')
                if a=='tick':
                    seconds=0 if b.get('initial') else 10; e['seconds']=e.get('seconds',0)+seconds
                    e['current']=lesson['id']; e.setdefault('position',{})[lesson['id']]=b.get('position',0) or 0
                    logs=e.setdefault('logs',[]); log=next((x for x in logs if x.get('l')==lesson['id'] and x.get('date')==time.strftime('%Y-%m-%d',time.gmtime())),None)
                    if not log: log={'l':lesson['id'],'date':time.strftime('%Y-%m-%d',time.gmtime()),'seconds':0}; logs.append(log)
                    log['seconds']+=seconds
                elif lesson.get('type')=='Quiz':
                    answers=b.get('answers',[]); questions=lesson.get('questions',[])
                    if len(answers)!=len(questions): raise ValueError('Answer all questions')
                    if c.get('limit') and sum(x.get('l')==lesson['id'] for x in e.get('attempts',[]))>=int(c['limit']): raise ValueError('Attempt limit reached. Contact support.')
                    for answer,q in zip(answers,questions):
                        if isinstance(q.get('answer'),list):
                            if not isinstance(answer,list) or not answer or len(set(answer))!=len(answer) or any(not isinstance(x,int) or x<0 or x>=len(q.get('options',[])) for x in answer): raise ValueError('Select valid answers')
                        elif not isinstance(answer,int) or answer<0 or answer>=len(q.get('options',[])): raise ValueError('Select a valid answer')
                    canonical=lambda x: sorted(x) if isinstance(x,list) else x
                    score=round(100*sum(canonical(answer)==canonical(q.get('answer')) for answer,q in zip(answers,questions))/max(1,len(questions)))
                    e.setdefault('attempts',[]).append({'l':lesson['id'],'at':int(time.time()*1000),'score':score,'answers':answers})
                    if score>=int(c.get('pass',70)) and lesson['id'] not in e['done']: e['done'].append(lesson['id'])
                elif lesson['id'] not in e['done']: e['done'].append(lesson['id'])
                if a=='complete' and c.get('sequence'):
                    index=c['lessons'].index(lesson)
                    if any(x['id'] not in e.get('done',[]) for x in c['lessons'][:index]): raise ValueError('Complete earlier lessons first')
                if a=='complete': e['updated']=int(time.time()*1000)
                else: e['updated']=int(time.time()*1000)
                if c.get('lessons') and all(x['id'] in e.get('done',[]) for x in c.get('lessons',[])):
                    if not e.get('completed'):
                        e['completed']=int(time.time()*1000)
                        student=next((x for x in d['users'] if x['id']==e['u']),None)
                        message=(student or {}).get('name','A student')+' has completed '+c.get('title','a course')+'.'
                        for admin in d['users']:
                            if can(admin,'Students'): notify(d,admin,message)
                    if any(x.get('type')=='Quiz' for x in c.get('lessons',[])) and not any(x.get('e')==e['id'] for x in d['certs']):
                        d['certs'].append({'id':str(uuid.uuid4()),'u':e['u'],'e':e['id'],'name':next(x for x in d['users'] if x['id']==e['u'])['name'],'title':c.get('title',''),'at':int(time.time()*1000),'validityDays':int(c.get('renew',0)),'expires':0,'status':'requested','revoked':False})
            elif a=='note':
                e=next(x for x in d['enrollments'] if x['id']==ident and x['u']==u['id']); e.setdefault('notes',{})[b['l']]={'text':b.get('text',''),'bookmark':bool(b.get('bookmark'))}
            elif a=='certificate_request':
                c=next(x for x in d['certs'] if x['id']==ident and x['u']==u['id'])
                if c.get('status') not in ('eligible','rejected'): raise ValueError('Certificate is not eligible for a request')
                c['status']='requested'
                for admin in d['users']:
                    if can(admin,'Students'): notify(d,admin,'Certificate approval requested: '+c.get('title',''))
            elif a in ('certificate_approve','certificate_reject','revoke'):
                if not can(u,'Students'): raise ValueError('Access denied')
                c=next(x for x in d['certs'] if x['id']==ident)
                if a=='certificate_approve':
                    if c.get('status') not in ('requested','eligible'): raise ValueError('Certificate is not awaiting approval')
                    approved=int(time.time()*1000); c.update(status='approved',approvedAt=approved,expires=approved+int(c.get('validityDays',0))*86400000 if c.get('validityDays') else 0)
                elif a=='certificate_reject':
                    if c.get('status') not in ('requested','eligible'): raise ValueError('Certificate is not awaiting approval')
                    if len(b.get('reason',''))>5000: raise ValueError('Reason is too long')
                    c.update(status='rejected',reason=b.get('reason',''))
                else:
                    if c.get('status')!='approved': raise ValueError('Only approved certificates can be revoked')
                    c['revoked']=True
                if a in ('certificate_approve','certificate_reject'):
                    student=next((x for x in d['users'] if x['id']==c.get('u')),None)
                    notify(d,student,'Certificate '+('approved' if a=='certificate_approve' else 'rejected')+': '+c.get('title',''))
            elif a=='settings':
                if u.get('role')!='owner': raise ValueError('Access denied')
                d['settings'].update({k:b[k] for k in ('brand','survey','signature') if k in b})
            elif a=='password':
                x=next(x for x in d['users'] if x['id']==u['id']); salt,digest=x['password'].split(':',1)
                if len(str(b.get('old','')))>200 or not hmac.compare_digest(hashlib.scrypt(str(b.get('old','')).encode(),salt=salt.encode(),n=16384,r=8,p=1,dklen=32).hex(),digest): raise ValueError('Incorrect current password')
                new=str(b.get('password',''))
                if not 10<=len(new)<=200: raise ValueError('Use 10–200 characters')
                if new==str(b.get('old','')): raise ValueError('Choose a different password')
                salt=secrets.token_hex(16); x['password']=salt+':'+hashlib.scrypt(new.encode(),salt=salt.encode(),n=16384,r=8,p=1,dklen=32).hex()
                x.pop('mustChangePassword',None); cancel_credentials(d,x['id'])
                revoke_sessions(u['id'],request.session.session_key)
            elif a in ('mfa_start','mfa_enable','mfa_disable','reset_mfa','mfa_recovery'):
                if a=='mfa_recovery':
                    if u.get('role')=='student' or not u.get('mfaSecret'): raise ValueError('Enable authenticator MFA first')
                    codes=[secrets.token_hex(2).upper()+'-'+secrets.token_hex(2).upper() for _ in range(8)]
                    hashed_codes=[]
                    for code_val in codes:
                        csalt=secrets.token_hex(16)
                        hashed_codes.append(csalt+':'+hashlib.scrypt(code_val.encode(),salt=csalt.encode(),n=16384,r=8,p=1,dklen=32).hex())
                    u['mfaRecoveryHashes']=hashed_codes
                    w.payload=d; w.save(update_fields=['payload'])
                    out=safe_view(d,u); out['recoveryCodes']=codes
                    return JsonResponse(out)
                if a=='reset_mfa':
                    if u.get('role')!='owner': raise ValueError('Access denied')
                    target=next((x for x in d['users'] if x['id']==ident and x.get('role')=='admin'),None)
                    if not target: raise ValueError('Administrator not found')
                    target.pop('mfaSecret',None); target.pop('mfaPending',None); target.pop('mfaRecoveryHashes',None)
                    revoke_sessions(target['id'])
                    notify(d,target,'Your authenticator MFA was reset by the owner. Please set it up again on your next sign-in.')
                elif u.get('role')=='student': raise ValueError('MFA is available for administrators only')
                else:
                    import pyotp
                    if a=='mfa_start':
                        if u.get('mfaSecret'): raise ValueError('Authenticator is already configured')
                        if not u.get('mfaPending'): u['mfaPending']=pyotp.random_base32()
                    elif a=='mfa_enable':
                        if u.get('mfaSecret'): raise ValueError('Authenticator is already configured')
                        secret=u.get('mfaPending')
                        key='atlas-setup:'+u['id']
                        if cache.get(key,0)>=10: raise ValueError('Too many attempts; try again in five minutes')
                        if not secret or not pyotp.TOTP(secret).verify(str(b.get('code','')).strip(),valid_window=1):
                            if not cache.add(key,1,300): cache.incr(key)
                            raise ValueError('Invalid authenticator code')
                        cache.delete(key)
                        codes=[secrets.token_hex(2).upper()+'-'+secrets.token_hex(2).upper() for _ in range(8)]
                        hashed_codes=[]
                        for code_val in codes:
                            csalt=secrets.token_hex(16)
                            hashed_codes.append(csalt+':'+hashlib.scrypt(code_val.encode(),salt=csalt.encode(),n=16384,r=8,p=1,dklen=32).hex())
                        u['mfaSecret']=secret; u['mfaRecoveryHashes']=hashed_codes; u.pop('mfaPending',None); d.pop('mfaSetupUri',None)
                        revoke_sessions(u['id'],request.session.session_key)
                        w.payload=d; w.save(update_fields=['payload'])
                        out=safe_view(d,u); out['recoveryCodes']=codes
                        return JsonResponse(out)
                    else:
                        raise ValueError('Authenticator protection is mandatory for administrators')
            elif a=='event':
                if not can(u,'Communications'): raise ValueError('Access denied')
                try:
                    if date.fromisoformat(b['date']).isoformat()!=b['date']: raise ValueError('Invalid event date')
                except (KeyError,TypeError,ValueError): raise ValueError('Invalid event date')
                if not str(b.get('title','')).strip() or len(b['title'])>250: raise ValueError('Check event title')
                d['events'].append({'id':str(uuid.uuid4()),'title':b['title'],'date':b['date']})
            elif a=='announce':
                if not can(u,'Communications'): raise ValueError('Access denied')
                if not str(b.get('text','')).strip() or len(b['text'])>10000: raise ValueError('Check announcement text')
                for x in d['users']:
                    if x.get('role')=='student' and (not b.get('group') or x.get('group')==b['group']): d['alerts'].append({'id':str(uuid.uuid4()),'u':x['id'],'text':b['text'],'read':False,'at':int(time.time()*1000)})
            elif a=='mail_retry':
                if not can(u,'Communications'): raise ValueError('Access denied')
                now=int(time.time()*1000)
                count=0
                for m in d.get('mailQueue',[]):
                    if ident=='all' or m.get('id')==ident:
                        m['attempts']=0; m['next']=now; m.pop('lastError',None); count+=1
                if not count: raise ValueError('No queued email matched')
            elif a=='bulk_cert_approve':
                if not can(u,'Students'): raise ValueError('Access denied')
                ids=set(b.get('ids') or [])
                approved=int(time.time()*1000); count=0
                for cert in d.get('certs',[]):
                    if cert.get('status') in ('requested','eligible') and (not ids or cert.get('id') in ids):
                        cert.update(status='approved',approvedAt=approved,expires=approved+int(cert.get('validityDays',0))*86400000 if cert.get('validityDays') else 0)
                        student=next((x for x in d['users'] if x['id']==cert.get('u')),None)
                        notify(d,student,'Certificate approved: '+cert.get('title',''))
                        count+=1
                if not count: raise ValueError('No pending certificates to approve')
            elif a=='bulk_students':
                if not can(u,'Students'): raise ValueError('Access denied')
                mode=b.get('mode'); ids=set(b.get('ids') or [])
                if mode not in ('deactivate','activate','group'): raise ValueError('Invalid bulk action')
                if not ids: raise ValueError('Select at least one student')
                for x in d['users']:
                    if x.get('role')=='student' and x.get('id') in ids:
                        if mode=='deactivate':
                            x['active']=False; revoke_sessions(x['id']); cancel_credentials(d,x['id'])
                        elif mode=='activate':
                            x['active']=True
                        elif mode=='group':
                            x['group']=str(b.get('group','') or '').strip()
            elif a=='read':
                for x in d['alerts']:
                    if x.get('u')==u['id']: x['read']=True
            elif a=='bank':
                if not can(u,'Courses'): raise ValueError('Access denied')
                options=b.get('options',[]); answer=b.get('answer')
                if not str(b.get('title','')).strip() or len(options)<2 or len(options)>50 or (isinstance(answer,list) and (not answer or len(set(answer))!=len(answer) or any(not isinstance(x,int) or x<0 or x>=len(options) for x in answer))) or (not isinstance(answer,list) and (not isinstance(answer,int) or answer<0 or answer>=len(options))): raise ValueError('Check question, options and correct answer')
                row={**b,'id':ident or str(uuid.uuid4())}; d['bank']=[x for x in d['bank'] if x['id']!=row['id']]+[row]
            elif a=='path':
                if not can(u,'Courses'): raise ValueError('Access denied')
                if not str(b.get('title','')).strip() or not b.get('courses') or len(set(b['courses']))!=len(b['courses']) or any(not any(c.get('id')==cid for c in d['courses']) for cid in b['courses']): raise ValueError('Select valid courses')
                row={**b,'id':ident or str(uuid.uuid4())}; d['paths']=[x for x in d['paths'] if x['id']!=row['id']]+[row]
            elif a=='ticket':
                if not str(b.get('subject','')).strip() or not str(b.get('text','')).strip() or len(b.get('subject',''))>250 or len(b.get('text',''))>10000 or len(b.get('context',''))>1000: raise ValueError('Check ticket details')
                row={'id':str(uuid.uuid4()),'u':u['id'],'at':int(time.time()*1000),'status':'Open','subject':b['subject'],'context':b.get('context',''),'messages':[{'name':u['name'],'text':b['text']}]}; d['tickets'].append(row)
                for admin in d['users']:
                    if can(admin,'Support'): notify(d,admin,'New concern: '+b['subject'])
            elif a=='reply':
                t=next(x for x in d['tickets'] if x['id']==ident)
                if t['u']!=u['id'] and not can(u,'Support'): raise ValueError('Access denied')
                if len(b.get('text',''))>10000: raise ValueError('Check reply text')
                if can(u,'Support') and b.get('status',t['status']) not in ('Open','In progress','Awaiting student','Resolved','Closed'): raise ValueError('Invalid ticket status')
                if b.get('text'): t['messages'].append({'name':u['name'],'text':b['text']})
                if can(u,'Support'): t['status']=b.get('status',t['status'])
                recipient=next((x for x in d['users'] if x['id']==(t['u'] if can(u,'Support') else d['users'][0]['id'])),None)
                if recipient: notify(d,recipient,'Support update: '+t['subject'])
            elif a=='feedback':
                e=next(x for x in d['enrollments'] if x['id']==ident and x['u']==u['id'])
                if not e.get('completed'): raise ValueError('Course feedback is available after completion')
                rating=int(b.get('rating',0))
                if rating not in range(1,6): raise ValueError('Select a rating from 1 to 5')
                e['feedback']={'rating':rating,'text':str(b.get('text','')).strip()}
            elif a=='remove':
                collection=b.get('collection'); rights={'rules':'Communications','events':'Communications','jobs':'Reports','paths':'Courses','bank':'Courses','tickets':'Support'}
                if collection not in rights or not can(u,rights[collection]): raise ValueError('Access denied')
                d[collection]=[x for x in d.get(collection,[]) if x.get('id')!=ident]
            elif a=='rule':
                if not can(u,'Communications'): raise ValueError('Access denied')
                if b.get('trigger') not in ('Inactive','Deadline','Completed','Recertification','Enrolled','Failed') or b.get('actionType') not in ('Assign','Restart','Notify','Alert admin'): raise ValueError('Invalid automation')
                if not isinstance(b.get('days'),int) or not 1<=b['days']<=36500: raise ValueError('Check rule interval')
                if b.get('actionType')=='Assign' and not next((x for x in d['courses'] if x.get('id')==b.get('target') and x.get('published')),None): raise ValueError('Select a published course to assign')
                if b.get('actionType')=='Restart' and b.get('trigger')!='Recertification': raise ValueError('Restart requires recertification')
                d['rules'].append({'id':str(uuid.uuid4()),'trigger':b['trigger'],'days':int(b.get('days',1)),'target':b.get('target'),'text':b.get('text',''),'c':b.get('c'),'action':b['actionType'],'sent':[]})
            elif a=='job':
                if not can(u,'Reports'): raise ValueError('Access denied')
                if int(b.get('days',0)) not in (1,7,30): raise ValueError('Choose a 1, 7, or 30 day interval')
                d['jobs'].append({**b,'id':str(uuid.uuid4()),'u':u['id'],'next':int(time.time()*1000)+86400000*int(b.get('days',1))})
            else: raise ValueError('Action not migrated yet: '+str(a))
            if a!='tick': d.setdefault('audit',[]).append({'name':u['name'],'at':int(time.time()*1000),'action':a,'detail':str(b.get('title') or b.get('subject') or b.get('email') or ident or b.get('collection') or b.get('text') or '')[:100]})
            w.payload=d; w.save(update_fields=['payload','updated_at']); return JsonResponse(safe_view(d,u))
        except (ValueError,KeyError,StopIteration,TypeError) as ex: return err(str(ex) or 'Invalid request')

@csrf_exempt
@require_POST
def upload_view(request):
    if request.headers.get('X-Atlas')!='1': return err('Forbidden',403)
    try: data=Workspace.objects.get(pk='default').payload
    except Workspace.DoesNotExist: return err('Workspace is not initialized',503)
    u=get_user(data,request)
    if not u: return err('Please sign in again',401)
    if not can(u,'Courses'): return err('Access denied',403)
    if not request.FILES: return err('Select a file')
    f=next(iter(request.FILES.values()))
    if f.size>250*1024*1024: return err('File exceeds 250 MB')
    ext=f.name.rsplit('.',1)[-1].lower()
    if ext not in ('mp4','webm','pdf','mp3','png','jpg','jpeg','webp','pptx','docx'): return err('Unsupported file type')
    header=f.read(16); f.seek(0)
    signatures={'png':header.startswith(b'\x89PNG\r\n\x1a\n'),'jpg':header.startswith(b'\xff\xd8\xff'),'jpeg':header.startswith(b'\xff\xd8\xff'),'webp':header[:4]==b'RIFF' and header[8:12]==b'WEBP','pdf':header.startswith(b'%PDF-'),'mp4':header[4:8]==b'ftyp','webm':header.startswith(b'\x1aE\xdf\xa3'),'mp3':header.startswith(b'ID3') or (len(header)>1 and header[0]==255 and header[1]&224==224),'docx':header.startswith(b'PK\x03\x04'),'pptx':header.startswith(b'PK\x03\x04')}
    if not signatures[ext]: return err('File content does not match its extension')
    asset=UploadedAsset.objects.create(file=f)
    return JsonResponse({'file':asset.file.name.rsplit('/',1)[-1]})

@require_GET
def file_view(request,name):
    from django.http import FileResponse
    try: data=Workspace.objects.get(pk='default').payload
    except Workspace.DoesNotExist: return err('Workspace is not initialized',503)
    u=get_user(data,request)
    if not u: return err('Please sign in again',401)
    try: asset=UploadedAsset.objects.get(file='files/'+name)
    except (UploadedAsset.DoesNotExist, UploadedAsset.MultipleObjectsReturned): return err('File not found',404)
    refs=[]
    for course in data.get('courses',[])+data.get('history',[]):
        if course.get('cover')==name: refs.append((course,None))
        for lesson in course.get('lessons',[]):
            if lesson.get('file')==name or any(x.get('file')==name for x in lesson.get('resources',[])): refs.append((course,lesson))
    today=time.strftime('%Y-%m-%d',time.gmtime())
    def enrolled(course): return any(e.get('u')==u['id'] and e.get('c')==course['id'] and e.get('version',1)==course.get('version',1) and any(c.get('id')==course['id'] and c.get('published') for c in data.get('courses',[])) and e.get('active',True) and (not e.get('start') or e['start']<=today) and (not e.get('expiry') or e['expiry']>=today) for e in data.get('enrollments',[]))
    permitted=can(u,'Courses')
    for course,lesson in refs:
        if lesson is None:
            permitted=permitted or u.get('role')!='student' or enrolled(course)
        elif enrolled(course):
            enrol=next((e for e in data['enrollments'] if e.get('u')==u['id'] and e.get('c')==course['id'] and e.get('version',1)==course.get('version',1) and e.get('active',True)),{})
            before=course.get('lessons',[])[:course.get('lessons',[]).index(lesson)]
            permitted=permitted or not course.get('sequence') or all(x.get('id') in enrol.get('done',[]) for x in before)
    if not permitted: return err('Access denied',403)
    return FileResponse(asset.file.open('rb'))

@require_GET
def verify_view(request,ident):
    from django.http import HttpResponse
    try: data=Workspace.objects.get(pk='default').payload
    except Workspace.DoesNotExist: return err('Certificate not found',404)
    cert=next((x for x in data.get('certs',[]) if x.get('id')==ident and x.get('status')=='approved'),None)
    if not cert: return err('Certificate not found',404)
    status='Revoked' if cert.get('revoked') else 'Valid'
    return HttpResponse('\n'.join([data.get('settings',{}).get('brand','Atlas'),status,cert.get('name',''),cert.get('title',''),str(cert.get('approvedAt',cert.get('at',''))),ident]),content_type='text/plain')

@require_GET
def certificate_view(request,ident):
    from django.http import HttpResponse
    from reportlab.pdfgen import canvas
    from io import BytesIO
    try: data=Workspace.objects.get(pk='default').payload
    except Workspace.DoesNotExist: return err('Certificate not found',404)
    u=get_user(data,request); cert=next((x for x in data.get('certs',[]) if x.get('id')==ident and x.get('status')=='approved' and not x.get('revoked') and (not x.get('expires') or x['expires']>=int(time.time()*1000))),None)
    if not u or not cert or (cert.get('u')!=u['id'] and not can(u,'Students') and not can(u,'Reports')): return err('Certificate is not available',403)
    buff=BytesIO(); doc=canvas.Canvas(buff,pagesize=(792,612)); doc.setStrokeColorRGB(.06,.45,.38); doc.rect(24,24,744,564); doc.setFillColorRGB(.07,.23,.26)
    for y,size,text in [(480,22,data.get('settings',{}).get('brand','Atlas')),(400,36,'Certificate of Completion'),(330,16,'Presented to'),(275,30,cert.get('name','')),(220,20,cert.get('title','')),(160,15,data.get('settings',{}).get('signature','Learning team'))]: doc.setFont('Helvetica',size); doc.drawCentredString(396,y,str(text))
    doc.save(); response=HttpResponse(buff.getvalue(),content_type='application/pdf'); response['Content-Disposition']='attachment; filename="completion-certificate.pdf"'; return response

@require_GET
def report_view(request,fmt):
    from django.http import HttpResponse
    from reportlab.pdfgen import canvas
    from io import BytesIO
    if fmt not in ('csv','xlsx','pdf'): return err('Invalid report format')
    try: data=Workspace.objects.get(pk='default').payload
    except Workspace.DoesNotExist: return err('Workspace is not initialized',503)
    u=get_user(data,request)
    if not u: return err('Please sign in again',401)
    if not can(u,'Reports'): return err('Access denied',403)
    people={x['id']:x for x in data.get('users',[])}; courses={x['id']:x for x in data.get('courses',[])}
    columns=['Student','Email','Group','Course','Version','Enrolled','Progress','Minutes','Attempts','Scores','Deadline','Updated','Completed','Rating','Feedback','Access']
    rows=[columns]
    for e in data.get('enrollments',[]):
        p=people.get(e.get('u'),{}); c=courses.get(e.get('c'),{}); total=len(c.get('lessons',[])); done=len(e.get('done',[]))
        enrolled=time.strftime('%Y-%m-%d',time.gmtime(int(e.get('created',0))/1000)) if e.get('created') else ''
        if request.GET.get('c') and request.GET['c']!=e.get('c'): continue
        if request.GET.get('group') and request.GET['group']!=p.get('group'): continue
        if request.GET.get('from') and enrolled<request.GET['from']: continue
        if request.GET.get('to') and enrolled>request.GET['to']: continue
        updated=e.get('updated') or 0; completed=e.get('completed') or 0
        values={'Student':p.get('name',''),'Email':p.get('email',''),'Group':p.get('group',''),'Course':c.get('title',''),'Version':e.get('version',''),'Enrolled':enrolled,'Progress':(str(round(done*100/total))+'%') if total else '0%','Minutes':round(e.get('seconds',0)/60),'Attempts':len(e.get('attempts',[])),'Scores':', '.join(str(x.get('score','')) for x in e.get('attempts',[])),'Deadline':e.get('due',''),'Updated':time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime(updated/1000)) if updated else '','Completed':time.strftime('%Y-%m-%d %H:%M:%S',time.gmtime(completed/1000)) if completed else '','Rating':(e.get('feedback') or {}).get('rating',''),'Feedback':(e.get('feedback') or {}).get('text',''),'Access':'Open' if e.get('active',True) and p.get('active') else 'Restricted'}
        rows.append([values[x] for x in columns])
    selected=request.GET.get('columns','').split(',') if request.GET.get('columns') else columns
    selected=[x for x in columns if x in selected]; indices=[columns.index(x) for x in selected]; rows=[[selected[columns.index(x)] for x in selected]]+[[row[i] for i in indices] for row in rows[1:]]
    if fmt=='csv':
        import csv
        buff=io.StringIO(); csv.writer(buff).writerows([[(chr(39)+v if isinstance(v,str) and v.lstrip().startswith(('=','+','-','@')) else v) for v in row] for row in rows]); response=HttpResponse(buff.getvalue(),content_type='text/csv'); response['Content-Disposition']='attachment; filename="atlas-report.csv"'; return response
    if fmt=='xlsx':
        from openpyxl import Workbook
        wb=Workbook(); ws=wb.active
        for row in rows:
            ws.append(row)
            for cell in ws[ws.max_row]:
                if cell.data_type=='f': cell.data_type='s'
        buff=BytesIO(); wb.save(buff); response=HttpResponse(buff.getvalue(),content_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'); response['Content-Disposition']='attachment; filename="atlas-report.xlsx"'; return response
    buff=BytesIO(); doc=canvas.Canvas(buff); y=800
    for row in rows:
        doc.drawString(35,y,' | '.join(str(x) for x in row)[:130]); y-=20
        if y<40: doc.showPage(); y=800
    doc.save(); response=HttpResponse(buff.getvalue(),content_type='application/pdf'); response['Content-Disposition']='attachment; filename="atlas-report.pdf"'; return response

@require_GET
def scheduled_view(request,ident):
    from django.http import HttpResponse
    try: data=Workspace.objects.get(pk='default').payload
    except Workspace.DoesNotExist: return err('Workspace is not initialized',503)
    u=get_user(data,request); job=next((x for x in data.get('jobs',[]) if x.get('id')==ident),None)
    if not u: return err('Please sign in again',401)
    if not can(u,'Reports') or not job or job.get('u')!=u['id'] or not job.get('snapshot'): return err('Report not found',404)
    response=HttpResponse(job['snapshot'],content_type='text/csv'); response['Content-Disposition']='attachment; filename="scheduled.csv"'; return response

@csrf_exempt
@require_POST
@never_cache
def password_reset_request(request):
    if request.headers.get('X-Atlas')!='1': return err('Forbidden',403)
    try: b=json.loads(request.body)
    except Exception: return err('Invalid JSON')
    email=str(b.get('email','')).strip().lower()
    throttle='atlas-reset:'+hashlib.sha256((email+'|'+request.META.get('REMOTE_ADDR','')).encode()).hexdigest()
    if cache.get(throttle,0)>=5: return err('Too many reset requests. Try again later.',429)
    if cache.add(throttle,1,900) is False:
        try: cache.incr(throttle)
        except ValueError: cache.set(throttle,1,900)
    generic={'ok':True,'message':'If an active account matches that email, a password reset link has been sent.'}
    try: validate_email(email)
    except ValidationError: return JsonResponse(generic)
    with transaction.atomic():
        try: w=Workspace.objects.select_for_update().get(pk='default')
        except Workspace.DoesNotExist: return JsonResponse(generic)
        d=w.payload
        user=next((x for x in d.get('users',[]) if x.get('email')==email and x.get('active')),None)
        if not user: return JsonResponse(generic)
        token=secrets.token_urlsafe(32)
        user['resetTokenHash']=hashlib.sha256(token.encode()).hexdigest()
        user['resetTokenExpires']=int(time.time()*1000)+1800*1000
        origin=(os.environ.get('FRONTEND_URL') or request.headers.get('Origin') or '').rstrip('/')
        link=f'{origin}/reset-password?token={token}' if origin else f'/reset-password?token={token}'
        brand=d.get('settings',{}).get('brand','Atlas')
        if settings.EMAIL_HOST:
            d.setdefault('mailQueue',[]).append({
                'id':str(uuid.uuid4()),'to':user['email'],
                'subject':brand+' password reset',
                'text':f"Hello {user.get('name','')},\n\nUse this single-use link to reset your {brand} password (expires in 30 minutes):\n{link}\n\nIf you did not request this, you can ignore this email.",
                'attempts':0,'next':int(time.time()*1000),
            })
        d.setdefault('audit',[]).append({'at':int(time.time()*1000),'u':'system','action':'password_reset_requested','target':user['id']})
        w.payload=d; w.save(update_fields=['payload'])
    return JsonResponse(generic)

@csrf_exempt
@require_POST
@never_cache
def password_reset_confirm(request):
    if request.headers.get('X-Atlas')!='1': return err('Forbidden',403)
    try: b=json.loads(request.body)
    except Exception: return err('Invalid JSON')
    token=str(b.get('token','')).strip()
    new=str(b.get('password',''))
    if not token: return err('Reset token is required')
    if not 10<=len(new)<=200: return err('Use 10–200 characters')
    token_hash=hashlib.sha256(token.encode()).hexdigest()
    now=int(time.time()*1000)
    with transaction.atomic():
        try: w=Workspace.objects.select_for_update().get(pk='default')
        except Workspace.DoesNotExist: return err('Workspace is not initialized',503)
        d=w.payload
        user=next((x for x in d.get('users',[]) if x.get('active') and x.get('resetTokenHash') and hmac.compare_digest(x['resetTokenHash'],token_hash)),None)
        if not user or int(user.get('resetTokenExpires',0))<now:
            return err('Reset link is invalid or has expired',400)
        salt=secrets.token_hex(16)
        user['password']=salt+':'+hashlib.scrypt(new.encode(),salt=salt.encode(),n=16384,r=8,p=1,dklen=32).hex()
        user.pop('resetTokenHash',None); user.pop('resetTokenExpires',None); user.pop('mustChangePassword',None)
        cancel_credentials(d,user['id'])
        revoke_sessions(user['id'])
        d.setdefault('audit',[]).append({'at':now,'u':user['id'],'action':'password_reset_completed','target':user['id']})
        w.payload=d; w.save(update_fields=['payload'])
    return JsonResponse({'ok':True,'message':'Password updated. Please sign in with your new password.'})

