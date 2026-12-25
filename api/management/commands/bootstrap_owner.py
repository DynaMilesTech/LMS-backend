import hashlib, os, secrets
from django.core.management.base import BaseCommand, CommandError
from api.models import Workspace

class Command(BaseCommand):
    help='Create a clean Atlas workspace and its initial owner.'
    def handle(self,*args,**opts):
        if Workspace.objects.filter(pk='default').exists(): raise CommandError('Workspace already exists; use import_legacy for an existing Atlas installation.')
        email=os.environ.get('ADMIN_EMAIL','').strip().lower(); password=os.environ.get('ADMIN_PASSWORD',''); name=os.environ.get('ADMIN_NAME','Administrator').strip()
        if not email or len(password)<10: raise CommandError('Set ADMIN_EMAIL and ADMIN_PASSWORD (at least 10 characters).')
        salt=secrets.token_hex(16); digest=hashlib.scrypt(password.encode(),salt=salt.encode(),n=16384,r=8,p=1,dklen=32).hex()
        owner={'id':secrets.token_hex(16),'name':name,'email':email,'password':salt+':'+digest,'role':'owner','group':'','active':True,'permissions':[],'last':0}
        Workspace.objects.create(key='default',payload={'users':[owner],'courses':[],'bank':[],'enrollments':[],'paths':[],'tickets':[],'alerts':[],'rules':[],'history':[],'certs':[],'audit':[],'mailQueue':[],'jobs':[],'events':[],'settings':{'brand':'Atlas','survey':'What helped you most, and what could we improve?','signature':'Learning team'}})
        self.stdout.write(self.style.SUCCESS(f'Created owner {email}'))
