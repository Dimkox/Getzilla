"""Optional composition for a read-only Factory PDF source observation."""

from __future__ import annotations

from time import monotonic

from .native_access import REQUEST_SECONDS, NativeAccessBroker, NativeAccessError, RegisteredQuery


def describe_pdf_pages(host, session, workflow_resource, source_scope):
    """Return advisory page locations for one current, registered PDF source."""
    from getzilla_factory.native_access import FactoryNativeAccessHost

    if type(host) is not FactoryNativeAccessHost or host._service._retrieval_enabled:
        raise NativeAccessError('native_access_denied')
    from getzilla_factory.landing_media import PDF_PAGES_DECODER_DIGEST, LandingMediaError, extract_pdf_pages

    query = RegisteredQuery('factory.source-text/v1', (source_scope,), {})
    broker = NativeAccessBroker._compose(host)
    deadline = monotonic() + REQUEST_SECONDS
    handle = broker.bind_native_request(session, workflow_resource)
    try:
        cut = broker.load_authorized_cut(handle, query, absolute_deadline=deadline)
        if len(cut.documents) != 1 or cut.documents[0].dependency.key != host._scopes.get(source_scope):
            raise NativeAccessError('native_access_denied')
        document = cut.documents[0]
        try:
            pages = tuple({'page': index, 'blank': not text.strip()} for index, text in
                          enumerate(extract_pdf_pages(document.content, absolute_deadline=deadline), 1))
        except (LandingMediaError, OSError):
            code = 'native_access_expired' if monotonic() >= deadline else 'native_access_unavailable'
            raise NativeAccessError(code) from None
        result = {'source_scope': source_scope, 'source_version': document.dependency.version,
            'source_sha256': document.dependency.content_sha256, 'decoder_sha256': PDF_PAGES_DECODER_DIGEST,
            'authority': False, 'pages': pages}
        broker.check_current(handle)
    finally:
        broker.discard(handle)
    if monotonic() >= deadline:
        raise NativeAccessError('native_access_expired')
    return result
