import csv, io, time
from django.core.management.base import BaseCommand
from django.db import transaction
from api.models import Workspace

class Command(BaseCommand):
    help='Evaluate Atlas automation rules and scheduled report jobs once; run from cron every minute.'
    def handle(self,*args,**opts):
        with transaction.atomic():
            try: w=Workspace.objects.select_for_update().get(pk='default')
            except Workspace.DoesNotExist: return
            d=w.payload; now=int(time.time()*1000); today=time.strftime('%Y-%m-%d',time.gmtime()); users={u['id']:u for u in d.get('users',[])}; courses={c['id']:c for c in d.get('courses',[])}; changed=False
            for rule in d.get('rules',[]):
                for e in list(d.get('enrollments',[])):
                    user=users.get(e.get('u')); course=courses.get(e.get('c'))
                    if not user or not user.get('active') or not course or (rule.get('c') and rule['c']!=e['c']) or not e.get('active',True): continue
                    if e.get('start') and e['start']>today or e.get('expiry') and e['expiry']<today: continue
                    trigger=rule.get('trigger'); age=now-int(e.get('updated') or e.get('created') or now); due=e.get('due') or ''
                    complete=bool(course.get('lessons')) and all(x.get('id') in e.get('done',[]) for x in course.get('lessons',[]))
                    cert=next((c for c in d.get('certs',[]) if c.get('e')==e['id'] and c.get('status')=='approved' and not c.get('revoked')),None)
                    match={'Inactive':not complete and age>=86400000*int(rule.get('days',1)), 'Deadline':not complete and bool(due) and today<=due<=time.strftime('%Y-%m-%d',time.gmtime(now+86400000*int(rule.get('days',1)))), 'Completed':complete, 'Recertification':bool(cert and cert.get('expires') and cert['expires']<=now+86400000*int(rule.get('days',1))), 'Enrolled':True, 'Failed':sum(a.get('score',100)<int(course.get('pass',70)) for a in e.get('attempts',[]))>=int(rule.get('days',1))}.get(trigger,False)
                    if not match or e['id'] in rule.setdefault('sent',[]): continue
                    rule['sent'].append(e['id']); changed=True
                    if rule.get('action')=='Assign':
                        target=courses.get(rule.get('target'))
                        if target and target.get('published') and not any(x.get('u')==e['u'] and x.get('c')==target['id'] for x in d.get('enrollments',[])):
                            d['enrollments'].append({'id':__import__('uuid').uuid4().hex,'u':e['u'],'c':target['id'],'version':target.get('version',1),'active':True,'done':[],'attempts':[],'notes':{},'logs':[],'seconds':0,'created':now})
                    elif rule.get('action')=='Restart':
                        d.setdefault('archived',[]).append(e.copy())
                        e.update(id=__import__('uuid').uuid4().hex,version=course.get('version',1),created=now,done=[],attempts=[],notes={},logs=[],seconds=0,completed=None,updated=None,current=None,position={})
                    else:
                        target=users.get(d['users'][0]['id']) if rule.get('action')=='Alert admin' and d.get('users') else user
                        d['alerts'].append({'id':__import__('uuid').uuid4().hex,'u':target['id'],'text':str(rule.get('text','Automation alert'))+' · '+course.get('title','')+' · '+user.get('name',''),'read':False,'at':now})
            people=users
            for job in d.get('jobs',[]):
                if int(job.get('next',0))>now: continue
                rows=[['Student','Email','Course','Progress']]
                for e in d.get('enrollments',[]):
                    user=people.get(e.get('u')); course=courses.get(e.get('c'))
                    if user and course and (not job.get('c') or job['c']==e['c']) and (not job.get('group') or job['group']==user.get('group')):
                        total=len(course.get('lessons',[])); rows.append([user['name'],user['email'],course.get('title',''),round(100*len(e.get('done',[]))/total) if total else 0])
                buff=io.StringIO(); csv.writer(buff).writerows(rows); job.update(snapshot=buff.getvalue(),generated=now,next=now+86400000*int(job.get('days',1))); changed=True
                d['alerts'].append({'id':__import__('uuid').uuid4().hex,'u':job['u'],'text':'Scheduled report is ready in Reports.','read':False,'at':now})
            if changed: w.payload=d; w.save(update_fields=['payload','updated_at']); self.stdout.write('Atlas automation jobs processed.')
