# SSH single-channel throughput

Compare Scoplen and the OpenSSH CLI on the same host and disposable server.
Run the script from the repository root with PowerShell 7, a running Linux
Docker daemon, `ssh`, `ssh-keygen`, Rust 1.99.0, and access to the Alpine
package repository.

```powershell
pwsh ./scripts/ssh-throughput.ps1
```

| Option | Default | Purpose |
| --- | --- | --- |
| `-BytesMiB` | 256 | MiB per transfer, from 16 to 1,024 |
| `-Samples` | 5 | Measured transfers per client and cipher, from 3 to 20 |
| `-Image` | `alpine:3.21` | Base image, optionally pinned by digest |

For each of `chacha20-poly1305@openssh.com` and `aes256-gcm@openssh.com`, both
clients pin the same generated host key and open one channel without a PTY
or compression. The server streams zero bytes in 64 KiB blocks. The script
checks the contents, exact byte count, and exit status of every transfer.
It times the interval from the first data byte to the last, with a 120-second
timeout. The script removes its temporary files and containers on exit.

After one warmup per client, the script alternates the order of each paired
sample. For each cipher it reports both median rates in MiB/s and the ratio
`100 × median(Scoplen) / median(OpenSSH)`. An invalid rate or a ratio below
80% fails the command. Use the same hardware and image for comparisons.
