from django.db import transaction
from django.urls import path, include
from rest_framework.routers import DefaultRouter
from accounts.views import UserViewSet
from safety.provider_sign_in import ProviderSignInView
from safety.saml_sign_in import SamlMetadataView, SamlSignInView, SamlStartView
from safety.limit import limited

app_name = "accounts"

router = DefaultRouter()
router.register(r"users", UserViewSet, basename="user")

#: The stop routes here (safety.stops.STOP_ROUTES): a demotion and an account's removal.
#: Never wrapped in a request transaction (ATOMIC_REQUESTS): wrapped, each would open the
#: request's transaction, and on SQLite wait for the database's write lock, before its
#: view ran. The removal deactivates in one UPDATE and removes the account's records
#: only once it is answered; a role change is one UPDATE, and a promotion's grant record (not a stop)
#: follows it in a write of its own, as it does wherever requests are not wrapped.
NON_ATOMIC_STOP_ROUTES = frozenset({"user-set-role", "user-detail"})

_routed = router.urls
for _pattern in _routed:
    if getattr(_pattern, "name", None) in NON_ATOMIC_STOP_ROUTES:
        transaction.non_atomic_requests(_pattern.callback)
        # A stop made through it waits a bounded time for the database (safety.limit).
        _pattern.callback = limited(_pattern.callback)

urlpatterns = [
    path("", include(_routed)),
    # Signing in by the identity provider's own statement (safety.provider_sign_in).
    path("provider-sign-in/", ProviderSignInView.as_view(), name="provider-sign-in"),
    # The same by a SAML 2.0 provider's (safety.saml_sign_in).
    path("saml/start/", SamlStartView.as_view(), name="saml-start"),
    path("saml/sign-in/", SamlSignInView.as_view(), name="saml-sign-in"),
    path("saml/metadata/", SamlMetadataView.as_view(), name="saml-metadata"),
]

