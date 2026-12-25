from django.contrib import admin
from django.urls import include, path

from api import urls as api_urls

urlpatterns = [
    path("admin/", admin.site.urls),
    path("accounts/", include("allauth.urls")),
    path("", include("shop.urls")),
    path("api/", include(api_urls)),
    path("hooks/", include(router.urls)),
    path("billing/", include([
        path("pay/", views.pay),
        path("webhooks/paystack/", views.paystack),
    ])),
]
