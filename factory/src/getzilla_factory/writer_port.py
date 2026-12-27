"""The port of a writer run: one interface for the no-model writer and for the writer with a model.

The dispatch of the launcher calls the port and knows no implementation. ``LocalWriter`` (the command
of the operator profile, no model) and ``LocalModelWriter`` (a headless model client behind its
replaceable adapter) are the two implementations; a change of contour changes the implementation,
not the dispatch.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from .execution_contracts import TaskPacketV1
    from .local_writer import IntegratedParentStart, LocalWriterResult, WriterStop


class WriterPort(Protocol):
    """Run one granted packet of a writer."""

    def run(self, packet: TaskPacketV1, prompt: str, stop: WriterStop | None = None,
            parent_results: tuple[dict, ...] = (), parent_starts: tuple[str, ...] = (),
            integrated_parent: IntegratedParentStart | None = None) -> LocalWriterResult: ...
