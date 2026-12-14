# SSH keystroke latency

Measure the time from sending a byte to receiving its echo over an authenticated
SSH session. For an in-process comparison with `russh`, run the example on an
idle machine.

```sh
cargo run --locked --release -p scoplen-ssh --example keystroke_latency
```

Both clients pin a disposable Ed25519 host key. The loopback server offers
`chacha20-poly1305@openssh.com` and echoes each byte immediately.

## Compare with OpenSSH

The external comparison requires PowerShell 7, a running Linux Docker daemon,
`ssh`, `ssh-keygen`, Rust 1.99.0, and access to the Alpine package repository.
Run the script from the repository root.

```powershell
pwsh ./scripts/ssh-keystroke-latency.ps1
```

Scoplen and the OpenSSH CLI each run `cat` in a session without a PTY.
The script uses a disposable server on a random loopback port and tests
`chacha20-poly1305@openssh.com` and `aes256-gcm@openssh.com` separately.
It removes its containers and temporary files after the run.

## Read the results

Each client performs 100 warmups and 1,000 measured exchanges in alternating
order. The output lists raw samples in microseconds, the minimum and maximum,
and the p50, p95, and p99 latencies. A byte mismatch or a five-second timeout
fails the run.

The timings include scheduling, encryption, loopback TCP, and server handling.
The OpenSSH CLI measurement also includes process and pipe overhead.
Neither comparison measures terminal rendering or a remote network path.
