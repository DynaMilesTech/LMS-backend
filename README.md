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


## Administrator and student onboarding

Existing owners/administrators without an authenticator must complete setup after their next password login. Scan the locally generated QR code or enter the manual secret, then verify a TOTP code. Subsequent logins require password AND authenticator code. The owner can delegate scoped access in Administrators. Keep a secure backup of owner authenticator recovery information; there is no self-service MFA reset in this release.

Student creation (including direct course enrollment, CSV imports and password resets) queues temporary credentials when SMTP is configured. First login must change the temporary password before any learning API is available. Existing students retain their password and receive normal assignment notifications, not password emails. Temporary credential mail is encrypted at rest using a key derived from DJANGO_SECRET_KEY and removed after sending or password change; the credential mail expires after 24 hours in the queue. Keep DJANGO_SECRET_KEY stable and private. The password is still visible in the recipient's email, so use temporary unique passwords and never email existing passwords.

Gmail SMTP setup: configure service environment variables SMTP_HOST=smtp.gmail.com, SMTP_PORT=587, SMTP_USER and SMTP_FROM with the sending Gmail address, and SMTP_PASSWORD with a Google app password (where supported). Never commit SMTP credentials. Run process_atlas_mail regularly; verify delivery using a controlled test inbox before production. Without SMTP, the UI reports that credentials must be shared securely.

Completed evaluations automatically create a certificate in review. Authorized administrators can approve or reject; approved certificates alone are downloadable. Existing eligible records appear as in review. Courses without a quiz still notify administrators on course completion but do not issue a certificate.

The API uses cache-backed login throttling. In a multi-worker deployment configure a shared Django cache and reverse-proxy rate limiting; the default local-memory cache is per process. Test PostgreSQL CI and SMTP independently before rollout. Deploy the paired frontend and backend changes together; this release uses existing JSON data fields and does not require a new migration.
