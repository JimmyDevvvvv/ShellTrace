# ShellTrace accuracy benchmark

Independent corpus: Metasploit x86/x64 payloads, SkyLined/Ferrie calc shellcodes, a Donut loader. Ground truth is from what each payload is known to do, not from ShellTrace. A *capability* (process_exec, network, injection, staging, shell, service, persistence, dll_load, api_hashing, discovery) counts as detected if the straight run shows it, or *after forcing* if the path explorer reaches it once a gate is flipped.

## Results

| metric | value |
| --- | --- |
| corpus samples | 43 (0 errored) |
| capability recall, straight run | 94% |
| capability recall, with path forcing | 94% |
| capabilities expected / missed | 119 / 7 |
| samples reaching a malicious effect | 37 / 43 |
| flagged malicious (risk ≥ 5) | 23 / 43 |
| benign blobs | 7 |
| benign false positives (risk ≥ 5) | 0 (FPR 0%) |

Per-arch capability recall (with forcing): x86 94%, x64 94%

## Misses and why

- **donut_x86_calc.bin** (x86): missed process_exec (expected api_hashing, dll_load, process_exec, detected api_hashing, dll_load)
- **stage_upexec.bin** (x86): missed network, process_exec (expected api_hashing, network, process_exec, staging, detected api_hashing, staging)
- **stager_reverse_http_proxy_pstore.bin** (x86): missed network, staging (expected api_hashing, network, staging, detected api_hashing, dll_load)
- **x64_apc.bin** (x64): missed injection (expected api_hashing, injection, detected api_hashing)
- **x64_migrate.bin** (x64): missed injection (expected api_hashing, injection, network, detected api_hashing, network)

## Benign blobs (false-positive study)

| blob | risk | flagged | findings |
| --- | --- | --- | --- |
| base64.bin | 0 | no | — |
| crc32.bin | 0 | no | — |
| math.bin | 0 | no | — |
| memcpy.bin | 0 | no | — |
| random_bytes.bin | 0 | no | — |
| sort.bin | 0 | no | — |
| strlen.bin | 0 | no | — |

## Every sample

| sample | arch | expected | detected | after forcing | risk | trust | stop |
| --- | --- | --- | --- | --- | --- | --- | --- |
| apc.bin | x86 | api_hashing, injection | api_hashing, discovery, injection, staging | — | 4.0 | high | fault |
| createthread.bin | x86 | api_hashing | api_hashing | — | 3.5 | low | fault |
| donut_x86_calc.bin | x86 | api_hashing, dll_load, process_exec | api_hashing, dll_load | — | 5.5 | high | step limit |
| ferrie_w32_calc.bin | x86 | api_hashing, process_exec | api_hashing, process_exec, shell | — | 3.5 | high | fault |
| ferrie_win_calc.bin | x86 | api_hashing, process_exec | api_hashing, process_exec, shell | — | 3.5 | high | fault |
| migrate.bin | x86 | api_hashing, injection, network | api_hashing, injection, network, staging | — | 3.0 | high | fault |
| single_create_remote_process.bin | x86 | api_hashing, injection, process_exec | api_hashing, injection, process_exec, shell | — | 4.0 | high | fault |
| single_exec.bin | x86 | api_hashing, process_exec | api_hashing, discovery, process_exec, shell | — | 4.5 | high | ExitThread (code 0) |
| single_loadlibrary.bin | x86 | api_hashing, dll_load | api_hashing, discovery, dll_load | — | 4.0 | high | ExitThread (code 0) |
| single_service_stuff.bin | x86 | api_hashing, service | api_hashing, persistence, service | — | 3.5 | high | ExitProcess |
| single_shell_bind_tcp.bin | x86 | api_hashing, network, process_exec, shell | api_hashing, discovery, network, process_exec, shell | — | 9.0 | high | ExitThread (code 0) |
| single_shell_hidden_bind_tcp.bin | x86 | api_hashing, network | api_hashing, discovery, network, process_exec, shell | — | 9.0 | high | ExitThread (code 0) |
| single_shell_reverse_tcp.bin | x86 | api_hashing, network, process_exec, shell | api_hashing, discovery, network, process_exec, shell | — | 8.5 | high | ExitThread (code 0) |
| stage_shell.bin | x86 | api_hashing, process_exec, shell | api_hashing, discovery, process_exec, shell | — | 4.5 | high | ExitThread (code 0) |
| stage_upexec.bin | x86 | api_hashing, network, process_exec, staging | api_hashing, staging | — | 2.5 | high | fault |
| stager_bind_ipknock_tcp.bin | x86 | api_hashing, network, staging | api_hashing, discovery, injection, network, process_exec, shell, staging | — | 10.0 | high | ExitThread (code 0) |
| stager_bind_tcp_nx.bin | x86 | api_hashing, network, staging | api_hashing, discovery, injection, network, process_exec, shell, staging | — | 10.0 | high | ExitThread (code 0) |
| stager_bind_tcp_rc4.bin | x86 | api_hashing, network, staging | api_hashing, discovery, injection, network, process_exec, shell, staging | — | 10.0 | high | ExitThread (code 0) |
| stager_hidden_bind_tcp.bin | x86 | api_hashing, network, staging | api_hashing, discovery, injection, network, process_exec, shell, staging | — | 10.0 | high | ExitThread (code 0) |
| stager_reverse_http.bin | x86 | api_hashing, network, staging | api_hashing, discovery, injection, network, process_exec, shell, staging | — | 10.0 | high | ExitThread (code 0) |
| stager_reverse_http_proxy_pstore.bin | x86 | api_hashing, network, staging | api_hashing, dll_load | — | 3.0 | high | fault |
| stager_reverse_https.bin | x86 | api_hashing, network, staging | api_hashing, discovery, injection, network, process_exec, shell, staging | — | 10.0 | high | ExitThread (code 0) |
| stager_reverse_https_proxy.bin | x86 | api_hashing, network, staging | api_hashing, discovery, injection, network, process_exec, shell, staging | — | 10.0 | high | ExitThread (code 0) |
| stager_reverse_ipv6_tcp_nx.bin | x86 | api_hashing, network, staging | api_hashing, discovery, injection, network, process_exec, shell, staging | — | 10.0 | high | ExitThread (code 0) |
| stager_reverse_tcp_dns.bin | x86 | api_hashing, network, staging | api_hashing, discovery, injection, network, process_exec, shell, staging | — | 10.0 | high | ExitThread (code 0) |
| stager_reverse_tcp_dns_connect_only.bin | x86 | api_hashing, network | api_hashing, network | — | 3.0 | high | fault |
| stager_reverse_tcp_nx.bin | x86 | api_hashing, network, staging | api_hashing, discovery, injection, network, process_exec, shell, staging | — | 10.0 | high | ExitThread (code 0) |
| stager_reverse_tcp_nx_allports.bin | x86 | api_hashing, network, staging | api_hashing, discovery, injection, network, process_exec, shell, staging | — | 10.0 | high | ExitThread (code 0) |
| stager_reverse_tcp_rc4.bin | x86 | api_hashing, network, staging | api_hashing, discovery, injection, network, process_exec, shell, staging | — | 10.0 | high | ExitThread (code 0) |
| stager_reverse_tcp_rc4_dns.bin | x86 | api_hashing, network, staging | api_hashing, discovery, injection, network, process_exec, shell, staging | — | 10.0 | high | ExitThread (code 0) |
| stager_reverse_winhttp.bin | x86 | api_hashing, network, staging | api_hashing, discovery, injection, network, process_exec, shell, staging | — | 10.0 | high | ExitThread (code 0) |
| x64_apc.bin | x64 | api_hashing, injection | api_hashing | — | 1.5 | high | fault |
| x64_ferrie_calc.bin | x64 | api_hashing, process_exec | api_hashing, process_exec, shell | — | 3.5 | high | fault |
| x64_migrate.bin | x64 | api_hashing, injection, network | api_hashing, network | — | 1.5 | high | fault |
| x64_remotethread.bin | x64 | api_hashing, injection | api_hashing, injection | — | 1.5 | high | thread returned to loader (exit code 0x1) |
| x64_single_exec.bin | x64 | api_hashing, process_exec | api_hashing, discovery, process_exec, shell | — | 4.5 | high | ExitThread (code 0) |
| x64_single_loadlibrary.bin | x64 | api_hashing, dll_load | api_hashing, discovery, dll_load | — | 4.0 | high | ExitThread (code 0) |
| x64_single_shell_bind_tcp.bin | x64 | api_hashing, network, process_exec, shell | api_hashing, discovery, network, process_exec, shell | — | 6.5 | high | ExitThread (code 0) |
| x64_single_shell_reverse_tcp.bin | x64 | api_hashing, network, process_exec, shell | api_hashing, discovery, network, process_exec, shell | — | 6.0 | high | ExitThread (code 0) |
| x64_stage_shell.bin | x64 | api_hashing, process_exec, shell | api_hashing, discovery, process_exec, shell | — | 4.5 | high | ExitThread (code 0) |
| x64_stager_bind_tcp_nx.bin | x64 | api_hashing, network, staging | api_hashing, discovery, network, process_exec, shell, staging | — | 6.5 | high | ExitThread (code 0) |
| x64_stager_reverse_https.bin | x64 | api_hashing, network, staging | api_hashing, network, staging | — | 5.0 | high | fault |
| x64_stager_reverse_tcp_nx.bin | x64 | api_hashing, network, staging | api_hashing, discovery, network, process_exec, shell, staging | — | 6.0 | high | ExitThread (code 0) |
