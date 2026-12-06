"""Raise CTFd /register and /login per-IP rate limits for shared-IP classroom LANs."""
import inspect

from CTFd.utils.decorators import ratelimit
from CTFd.utils.decorators.visibility import check_registration_visibility

LAN_AUTH_LIMIT = 120
LAN_AUTH_INTERVAL = 60


def load(app):
    if "auth.register" in app.view_functions:
        raw_register = inspect.unwrap(app.view_functions["auth.register"])
        app.view_functions["auth.register"] = check_registration_visibility(
            ratelimit(method="POST", limit=LAN_AUTH_LIMIT, interval=LAN_AUTH_INTERVAL)(
                raw_register
            )
        )
    if "auth.login" in app.view_functions:
        raw_login = inspect.unwrap(app.view_functions["auth.login"])
        app.view_functions["auth.login"] = ratelimit(
            method="POST", limit=LAN_AUTH_LIMIT, interval=LAN_AUTH_INTERVAL
        )(raw_login)
