"""GigaChat OAuth token request.

Stub for the Factory packet of issue 905 (GZDEV-388): the packet fills in the behavior.
The request itself is made only through the transport that the caller passes in.
"""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class GigaChatSettings:
    """Connection data of one GigaChat key. `api_key` is secret."""

    token_url: str
    client_id: str
    api_key: str = field(repr=False)
    scope: str
    ca_bundle: str | None = None


class GigaChatOAuthError(ValueError):
    """A refusal with a fixed code. The text never holds the key or a token."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def fetch_token(settings, transport):
    """Not implemented in the stub (issue 905)."""
    raise GigaChatOAuthError("not_implemented")


def load_settings(path):
    """Not implemented in the stub (issue 905)."""
    raise GigaChatOAuthError("not_implemented")
