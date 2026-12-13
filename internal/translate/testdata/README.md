# Graylog 7.2.3 fixture

`graylog-dualstream.json` is a typed search response captured on 2026-12-10 from the integration stand as Alice. The query `message:DUALSTREAM` selected the existing synthetic message shared with the `app` and `app-errors` streams. The message identifier was replaced with `fixture-dualstream-message`. The response preserves the original schema, fields, timestamp, and the empty title of the stream outside Alice’s access.

The same message confirmed the timestamp boundary behavior. For a one-second timestamp histogram, Graylog grouped the message at 12:11:28.000 UTC into the bucket keyed 12:11:28.000 UTC. A timerange starting at that timestamp included it. Both search and aggregate requests with that exact upper bound excluded it, and both included it when the upper bound advanced by one millisecond. The aggregate also returned the message’s accounted size of 180 bytes.
