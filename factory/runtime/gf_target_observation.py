"""Backward-compatible read-only host facade for the installed observer."""

from factory.runtime.gf_deploy_next import DeployRefused
from getzilla_factory import gf_target_observation as _observer

ROOT = _observer.ROOT
SERVER = _observer.SERVER
WORKER = _observer.WORKER
CONTROL_SOCKET = _observer.CONTROL_SOCKET
TARGET_MAX_AGE_NS = _observer.TARGET_MAX_AGE_NS
TARGET_MAX_PROBE_NS = _observer.TARGET_MAX_PROBE_NS
TargetObservation = _observer.TargetObservation


def observe_factory_target(sha):
    try:
        return _observer.observe_factory_target(sha)
    except _observer.DeployRefused as exc:
        raise DeployRefused(str(exc)) from exc


def recheck_factory_target(observation):
    try:
        return _observer.recheck_factory_target(observation)
    except _observer.DeployRefused as exc:
        raise DeployRefused(str(exc)) from exc
