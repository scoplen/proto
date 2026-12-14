# SSH channel backpressure

Run the channel tests against a disposable in-process `russh` server.

```sh
cargo test --locked -p scoplen-ssh --test channel_backpressure -- --nocapture
```

The test streams 8 MiB in 32 KiB blocks in each direction. Pausing the
receiver lets the sender fill the available SSH window and bounded queues.
The completed byte count must stabilize below 4 MiB from client to server
and 6 MiB from server to client. After reads resume, the test checks each
byte and the exact length of the transfer.

A separate case holds the receive window of one channel at zero while a
second channel delivers a byte on the same connection. The test samples
stalled transfers every 200 ms and limits waits to 15 seconds.

These bounds measure how much data the sender can hand off while a reader
is paused. Process memory and peak heap use require separate measurements.
