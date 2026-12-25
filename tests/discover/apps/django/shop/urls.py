from django.urls import path, re_path

from . import views
from .routers import router as shop_router

urlpatterns = [
    path("checkout/", views.checkout),
    path("products/<slug:slug>/", views.product),
    path("contact/", views.contact),
    re_path(r"^coupon/apply/$", views.apply_coupon),
    path("orders/<int:pk>/invoice/", views.invoice),
]
urlpatterns += shop_router.urls
