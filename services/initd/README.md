# initd update supervision

The optional release-stage probe (`RUSTOS_INITD_RELEASE_PROBE=1`) has at most
one worker and never waits for that worker on the supervision loop. The worker
uses the original startup deadline, if any. Before IPC submission, endpoint
lookup or deadline failure is safe to retry. Once the loader request is sent,
all transport failures, malformed replies, and loader error replies are
ambiguous: loaderd can have reached rootd before reporting an error. Initd
therefore retains that unknown outcome and disables automatic probe retries;
a lost worker is treated the same way. A successful reply is terminal.

This does not make ordinary update inspection or rollback sealing asynchronous,
and does not reconcile an unknown probe outcome across initd restart. A durable,
exact update transaction identity and authoritative query are needed to do so.
