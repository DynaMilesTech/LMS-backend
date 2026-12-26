"""First-login gates and protected temporary credential mail."""
import base64
import hashlib
import io
import time
import uuid
from django.conf import settings
from cryptography.fernet import Fernet
import pyotp
import qrcode
from qrcode.image.svg import SvgPathImage

RIGHTS = ('Students', 'Courses', 'Reports', 'Support', 'Communications')

def pending(user):
    if user.get('role') in ('owner', 'admin') and not user.get('mfaSecret'):
        return 'authenticator'
    if user.get('mustChangePassword'):
        return 'password'
    return ''

def security(user, brand):
    secret = user.get('mfaPending', '')
    result = {'mfaEnabled': bool(user.get('mfaSecret')), 'mfaPending': bool(secret)}
    if secret and not result['mfaEnabled']:
        uri = pyotp.TOTP(secret).provisioning_uri(user['email'], issuer_name=brand)
        buffer = io.BytesIO()
        qrcode.make(uri, image_factory=SvgPathImage).save(buffer)
        result.update(setupSecret=secret, qr='data:image/svg+xml;base64,' + base64.b64encode(buffer.getvalue()).decode())
    return result

def cipher():
    key = hashlib.sha256(('atlas-credential-mail:' + settings.SECRET_KEY).encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))

def cancel_credentials(data, user_id):
    data['mailQueue'] = [m for m in data.get('mailQueue', []) if m.get('credentialUser') != user_id]

def queue_credentials(data, user, password):
    cancel_credentials(data, user['id'])
    if not settings.EMAIL_HOST:
        return
    brand = data.get('settings', {}).get('brand', 'Atlas')
    text = (f"Hello {user['name']},\n\nYour {brand} account is ready.\n"
            f"Username: {user['email']}\nTemporary password: {password}\n"
            "You must change this password when you first sign in. Do not forward these credentials.")
    data.setdefault('mailQueue', []).append({
        'id': str(uuid.uuid4()), 'to': user['email'], 'subject': brand + ' account credentials',
        'encryptedText': cipher().encrypt(text.encode()).decode(), 'credentialUser': user['id'],
        'attempts': 0, 'next': int(time.time()*1000),
    })
