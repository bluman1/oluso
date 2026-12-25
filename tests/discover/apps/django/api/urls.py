from django.urls import include, path
from rest_framework.routers import DefaultRouter

from . import views

router = DefaultRouter()
router.register(r"invitations", views.InviteViewSet, basename="invite")
router.register(r"hooks/webhooks", views.WebhookViewSet)  # a resource people manage

urlpatterns = [
    path("otp/send/", views.send_otp),
    path("otp/verify/", views.verify_otp),
    path("webhooks/stripe/", views.stripe_webhook),
    path("webhooks/endpoints/", views.webhook_endpoints),
    path("email/domains/<str:domain>/verify/", views.verify_domain),
    path("", include(router.urls)),
]
