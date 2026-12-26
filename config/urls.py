from django.contrib import admin
from django.urls import path
from api import views

urlpatterns = [
    path('admin/', admin.site.urls),
    path('health/', views.health),
    path('login', views.login_view),
    path('logout', views.logout_view),
    path('password-reset/request', views.password_reset_request),
    path('password-reset/confirm', views.password_reset_confirm),
    path('state', views.state_view_api),
    path('action', views.action_view),
    path('upload', views.upload_view),
    path('files/<str:name>', views.file_view),
    path('certificate/<str:ident>', views.certificate_view),
    path('verify/<str:ident>', views.verify_view),
    path('report/<str:fmt>', views.report_view),
    path('scheduled/<str:ident>', views.scheduled_view),
]
