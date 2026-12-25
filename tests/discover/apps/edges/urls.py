from django.urls import include, path, re_path

urlpatterns = [
    re_path(r"^(?:en|fr)/accounts/", include("allauth.urls")),
    path("invite/", views.invite),
]
