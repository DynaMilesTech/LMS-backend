# Atlas Django API

Python 3.11+, Django 5.2, Django REST Framework, PostgreSQL (production), and Django sessions.

## Local setup

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python manage.py migrate
$env:ADMIN_EMAIL = 'owner@example.org'
$env:ADMIN_PASSWORD = 'use-a-unique-password'
python manage.py bootstrap_owner
python manage.py runserver 0.0.0.0:8000
```

Set `DATABASE_URL` to a PostgreSQL URL for deployment. Also set `DJANGO_SECRET_KEY`, `DJANGO_ALLOWED_HOSTS`, `CORS_ALLOWED_ORIGINS`, and `CROSS_SITE_API=1` when the frontend uses a different site. Keep HTTPS enabled for cross-site session cookies.

Existing installations can be copied with `python manage.py import_legacy ..\data\atlas.db` after migrations and database configuration. Back up both the old data directory and target database first.

Run `python manage.py run_atlas_jobs` and `python manage.py process_atlas_mail` once per minute from the host scheduler to evaluate learning automations, create scheduled report snapshots, and send queued email. Configure `SMTP_HOST`, `SMTP_PORT`, `SMTP_FROM`, `SMTP_USER`, and `SMTP_PASSWORD` in the service environment. Delivery failures retry with backoff up to five attempts and then appear in the audit log.

The UI is served separately from `../frontend/public`; set `window.ATLAS_API_BASE` in `frontend/public/config.js` to this service's public API origin.
