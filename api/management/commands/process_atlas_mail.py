import time
from django.conf import settings
from django.core.mail import EmailMessage
from django.core.management.base import BaseCommand
from django.db import transaction
from api.models import Workspace
from api.onboarding import cipher

class Command(BaseCommand):
    help='Send due Atlas mail queue items; run once per minute.'
    def handle(self,*args,**opts):
        if not settings.EMAIL_HOST: return
        with transaction.atomic():
            try: w=Workspace.objects.select_for_update().get(pk='default')
            except Workspace.DoesNotExist: return
            data=w.payload; queue=data.setdefault('mailQueue',[]); now=int(time.time()*1000); due=[x for x in queue if x.get('next',0)<=now][:5]; failed=[]; sent=0
            for item in due:
                item['attempts']=item.get('attempts',0)+1
                try:
                    text=cipher().decrypt(item['encryptedText'].encode(), ttl=86400).decode() if item.get('encryptedText') else item.get('text','')
                    message=EmailMessage(item.get('subject','Atlas learning update'),text,settings.DEFAULT_FROM_EMAIL,[item['to']])
                    if item.get('attachment'): message.attach('report.csv',item['attachment'],'text/csv')
                    message.send(fail_silently=False); sent+=1
                except Exception as exc:
                    item['error']=str(exc)[:500]
                    if item['attempts']>=5:
                        data.setdefault('audit',[]).append({'name':'System','at':now,'action':'Email permanently failed','detail':item.get('to','')})
                    else:
                        item['next']=now+min(3600,60*2**item['attempts'])*1000; failed.append(item)
            due_ids={item['id'] for item in due}
            data['mailQueue']=[item for item in queue if item['id'] not in due_ids]+failed
            if due: w.payload=data; w.save(update_fields=['payload','updated_at'])
        if sent: self.stdout.write(f'Sent {sent} Atlas email(s).')

