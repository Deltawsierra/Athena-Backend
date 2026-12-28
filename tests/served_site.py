"""The test site as ``serve.sh`` serves it to the tests that start a server: the tests' own, over
a store of that test's and with no engine to ask."""

import os

from tests.settings_test import *  # noqa: F403

DATABASES = {
    "default": {
        **DATABASES["default"],  # noqa: F405
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": os.environ["SERVED_STORE"],
    }
}
ALLOWED_HOSTS = ["127.0.0.1"]
SECURE_SSL_REDIRECT = False
CYBERENGINE_OPERATOR_KEY = ""
