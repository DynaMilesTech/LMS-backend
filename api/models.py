from django.db import models


class Workspace(models.Model):
    """The Atlas tenant state. PostgreSQL is the production database."""
    key = models.CharField(max_length=100, primary_key=True, default="default")
    payload = models.JSONField(default=dict)
    updated_at = models.DateTimeField(auto_now=True)

class UploadedAsset(models.Model):
    file = models.FileField(upload_to='files/')
    created_at = models.DateTimeField(auto_now_add=True)
