# Windows updater fixture retained an orphan output handle

In [PR #666](https://github.com/Dimkox/Getzilla/pull/666), the new interrupted-updater test waited for an installer completion marker but did not drain the orphan installer's inherited output handle. The marker proved that the fixture body had finished, not that the process had closed its handles.

The required Windows job in [run 46477960209](https://github.com/Dimkox/Getzilla/actions/runs/46477960209) failed at commit de987d4b0d2a27692cb96cf087195c0ee4466978 while removing the fixture's process.log: WinError32 reported that another process still owned the file. The behavioral assertion had completed. This was a test-lifecycle failure; it did not establish a production activation failure.

The fixture now captures process output through pipes, releases the waiting installers, and calls communicate before temporary-directory cleanup. Inherited stderr keeps that drain open until the orphan finishes. Popen contexts close the test-owned handles. The interruption assertion remains unchanged.

The failed Windows run remains failed. Linux repetition qualifies the local control only; a new exact-head Windows result is required before merge.

A separate local recording attempt also correctly refused reviews because original task scope had not been acknowledged against the typed package. The coordinator submitted the documented exact --ack-scope request, preserved the rejection, and obtained a new context revision. Old review markers are not relabeled; fresh reviews bind the new context.
