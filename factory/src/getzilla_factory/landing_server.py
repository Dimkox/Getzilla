"""Explicit server-owned landing resources. Defaults never acquire model credentials."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
import stat

from .landing_host_config import _check_ancestry, _private_directory
from .landing_intake import PrivateLandingBlobStore
from .landing_runtime import compose_unavailable_landing, implemented_live_binding
from .landing_service import LandingApplicationService
from .landing_sqlite_store import SQLiteLandingJobStore
from .settings import FactorySettings, SettingsError


@dataclass
class OwnedLandingRuntime:
    service: LandingApplicationService
    store: SQLiteLandingJobStore | None
    close_provider: Callable[[], None] | None = None

    def close(self) -> None:
        try:
            if self.close_provider is not None:
                self.close_provider()
        finally:
            if self.store is not None:
                self.store.close()


def compose_server_landing(
    settings: FactorySettings, *, repository_root: Path, qwen_env_file: Path | None = None,
    provider_env_file: Path | None = None,
    factory_service=None,
    configure_paid_authority=None,
) -> OwnedLandingRuntime | None:
    settings.validate_landing()
    if settings.landing_live_enabled:
        from .factory_stop import FactoryStopError, require_factory_service
        try:
            require_factory_service(factory_service)
        except FactoryStopError:
            raise SettingsError('live landing requires canonical Factory stop authority') from None
    if settings.landing_provider == "openrouter-free" and (provider_env_file is not None or qwen_env_file is not None):
        raise SettingsError("free landing must not acquire provider credentials")
    if provider_env_file is not None and qwen_env_file is not None:
        raise SettingsError("select one provider credential file")
    if settings.landing_quarantine_path is None:
        return None
    roots = tuple(path for path in (
        settings.landing_state_path, settings.landing_quarantine_path,
        settings.landing_scratch_path, settings.landing_output_path,
    ) if path is not None)
    # The legacy unavailable/in-memory mode retains its existing root creation.
    if settings.landing_state_path is not None:
        for path in roots:
            _private_directory(path, repository_root=repository_root)
    if settings.landing_live_enabled:
        from .landing_renderer import ExactGitLandingWorkspace

        source = settings.landing_source_path
        if settings.landing_provider == "openrouter-free":
            for path in (settings.landing_free_socket_path, settings.landing_free_models_path):
                if path == repository_root or repository_root in path.parents or path in repository_root.parents:
                    raise SettingsError("free landing profile must be outside the control repository")
        if provider_env_file is not None and (
            not provider_env_file.is_absolute() or provider_env_file.anchor == "//" or ".." in provider_env_file.parts
            or any(provider_env_file == root or root in provider_env_file.parents
                   for root in (*roots, source, repository_root) if root is not None)
        ):
            raise SettingsError("provider credential file must be outside landing roots")
        if qwen_env_file is not None and settings.landing_provider.startswith("qwen"):
            if (not qwen_env_file.is_absolute() or qwen_env_file.anchor == "//" or ".." in qwen_env_file.parts
                    or any(qwen_env_file == root or root in qwen_env_file.parents
                           for root in (*roots, source, repository_root) if root is not None)):
                raise SettingsError("Qwen credential file must be outside landing roots")
        _trusted_source(source, repository_root=repository_root)
        ExactGitLandingWorkspace(
            source, scratch_root=settings.landing_scratch_path
        ).validate_source()
    owned_store = None
    free_provider = None
    try:
        # Acquire the store's process-lifetime writer lock before quarantine
        # startup purges or interrupted-job recovery can affect another process.
        if settings.landing_state_path is not None:
            owned_store = SQLiteLandingJobStore(
                settings.landing_state_path, repository_root=repository_root
            )
        blobs = PrivateLandingBlobStore(
            settings.landing_quarantine_path, repository_root=repository_root
        )
        if not settings.landing_live_enabled:
            service = compose_unavailable_landing(blobs, store=owned_store)
        elif settings.landing_provider == "openrouter-free":
            from .landing_free import FreeProxyLandingNormalizer, FreeProxyLandingProfile
            from .landing_runtime import create_landing_artifact_builder

            profile = FreeProxyLandingProfile.from_catalog(
                settings.landing_free_socket_path, settings.landing_free_models_path
            )
            free_provider = FreeProxyLandingNormalizer(profile)
            service = LandingApplicationService(
                owned_store, blobs, free_provider, profile_digest=profile.profile_digest,
                artifact_builder=create_landing_artifact_builder(
                    binding=implemented_live_binding(enabled=True),
                    source_repository=settings.landing_source_path,
                    scratch_root=settings.landing_scratch_path,
                    output_directory=settings.landing_output_path,
                ),
                factory_service=factory_service,
            )
        else:
            from .landing_http import HttpLandingProfile
            from .landing_live_executors import (
                qwen_api_key,
                compose_landing_live_grok,
                compose_landing_live_qwen,
                compose_landing_live_provider,
                provider_api_key,
            )

            profile = HttpLandingProfile.for_provider(settings.landing_provider, available=True)
            if configure_paid_authority is None:
                raise SettingsError("explicit paid authority required")
            if provider_env_file is None and (qwen_env_file is None or profile.provider_id != "qwen"):
                raise SettingsError("scoped provider credential file required")
            compose = (
                compose_landing_live_grok if settings.landing_provider in {"grok", "grok-vision"}
                else compose_landing_live_qwen if profile.provider_id == "qwen"
                else compose_landing_live_provider
            )
            # This is runtime-only opt-in acquisition, after all path/source
            # validation and ownership checks. Never persist or log the value.
            admission = configure_paid_authority(owned_store, profile)
            from .paid_admission import PaidExecutionAdmission
            if type(admission) is not PaidExecutionAdmission or admission.store is not owned_store:
                raise SettingsError("shared durable paid authority required")
            def credential_loader():
                return (provider_api_key(profile.provider_id, env_file=provider_env_file)
                         if provider_env_file is not None
                         else qwen_api_key(env_file=qwen_env_file))
            service = compose(
                credential_loader=credential_loader,
                admission=admission,
                factory_service=factory_service,
                binding=implemented_live_binding(enabled=True),
                profile=profile,
                source_repository=settings.landing_source_path,
                scratch_root=settings.landing_scratch_path,
                output_directory=settings.landing_output_path,
                blobs=blobs, store=owned_store,
            )
        return OwnedLandingRuntime(service, owned_store, free_provider.close if free_provider is not None else None)
    except BaseException:
        try:
            if free_provider is not None:
                free_provider.close()
        finally:
            if owned_store is not None:
                owned_store.close()
        raise


def _trusted_source(path: Path, *, repository_root: Path) -> None:
    _check_ancestry(path)
    if path == repository_root or repository_root in path.parents or path in repository_root.parents:
        raise SettingsError("landing source must be separate from the control repository")
    metadata = (path / ".git").lstat()
    if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
        raise SettingsError("landing source must be an independent checkout")


def compose_owned_shared_profile(owned, settings, *, profile_id, configure_paid_authority,
                                 credential_loader, factory_service, transport=None):
    """Compose another permitted executor inside the existing writer owner.

    The owner supplies its finite authority and loader. This function never opens
    a database, reads a caller credential, or serializes an admission object.
    """
    from .factory_stop import require_factory_service
    from .landing_http import HttpLandingProfile
    from .landing_live_executors import compose_landing_live_provider, compose_landing_live_qwen, compose_landing_live_grok
    from .paid_admission import PaidExecutionAdmission
    if type(owned) is not OwnedLandingRuntime or owned.store is None:
        raise SettingsError('shared durable owner required')
    require_factory_service(factory_service)
    profile = HttpLandingProfile.for_provider(profile_id,available=True)
    admission = configure_paid_authority(owned.store,profile)
    if type(admission) is not PaidExecutionAdmission or admission.store is not owned.store:
        raise SettingsError('shared durable paid authority required')
    compose = compose_landing_live_qwen if profile.provider_id == 'qwen' else compose_landing_live_grok if profile.provider_id == 'grok' else compose_landing_live_provider
    service = compose(
        credential_loader=credential_loader,admission=admission,factory_service=factory_service,
        binding=implemented_live_binding(enabled=True),profile=profile,
        source_repository=settings.landing_source_path,scratch_root=settings.landing_scratch_path,
        output_directory=settings.landing_output_path,blobs=owned.service._blobs,store=owned.store,
        transport=transport,clock=None,
    )
    return service,admission
