import json, shutil, sqlite3
from pathlib import Path
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from api.models import Workspace, UploadedAsset

class Command(BaseCommand):
    help = 'Import Atlas JSON state and uploaded files from the legacy Node installation.'
    def add_arguments(self, parser): parser.add_argument('sqlite_path')
    def handle(self, *args, **opts):
        db=Path(opts['sqlite_path']).resolve()
        if not db.is_file(): raise CommandError(f'SQLite database not found: {db}')
        try:
            with sqlite3.connect(db) as conn:
                row=conn.execute('SELECT json FROM vault WHERE i=1').fetchone()
        except sqlite3.Error as exc: raise CommandError(f'Could not read Atlas vault: {exc}')
        if not row: raise CommandError('No Atlas state found in the vault table')
        try: payload=json.loads(row[0])
        except json.JSONDecodeError as exc: raise CommandError(f'Invalid Atlas state JSON: {exc}')
        if not isinstance(payload,dict) or not isinstance(payload.get('users'),list): raise CommandError('Unexpected Atlas state shape')
        Workspace.objects.update_or_create(key='default',defaults={'payload':payload})
        old_files=db.parent/'files'; target=Path(settings.MEDIA_ROOT)/'files'; target.mkdir(parents=True,exist_ok=True)
        copied=0
        if old_files.exists():
            for src in old_files.iterdir():
                if src.is_file():
                    dst=target/src.name
                    if not dst.exists(): shutil.copy2(src,dst); copied+=1
                    UploadedAsset.objects.get_or_create(file=f'files/{src.name}')
        self.stdout.write(self.style.SUCCESS(f'Imported {len(payload["users"])} users and {copied} uploaded files.'))
