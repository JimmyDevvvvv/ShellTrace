"""
Ground truth for the benchmark corpus, derived from what each payload is
known to do (Metasploit payload names, the SkyLined/Ferrie calc shellcodes,
and Donut) -- independent of ShellTrace's own output.

Each entry lists the capabilities the sample is expected to show and the
arch / network scenario needed to drive it to completion. A capability is a
coarse behaviour class so the benchmark does not depend on exact ATT&CK IDs:

  api_hashing  process_exec  shell  network  staging  injection
  persistence  service  dll_load  discovery

`gated` means the interesting behaviour is behind an environment check, so
the straight run may show nothing and the path explorer has to reach it.
"""

CAP_TECHNIQUES = {           # capability -> ATT&CK IDs that count as evidence for it
    "api_hashing": {"T1027.007"},
    "process_exec": {"T1106", "T1059"},
    "shell": {"T1059", "T1106"},
    "network": {"T1071.001", "T1095", "T1571", "T1105"},
    "staging": {"T1620", "T1105"},
    "injection": {"T1055", "T1055.001", "T1055.002", "T1055.003", "T1055.004", "T1620"},
    "persistence": {"T1547.001", "T1543.003", "T1547.009"},
    "service": {"T1543.003", "T1569.002"},
    "dll_load": {"T1129", "T1574"},
    "discovery": {"T1082", "T1057", "T1033", "T1497"},
}

# raw-byte samples need an entry point / args appended; the benchmark appends these
APPEND = {
    "single_exec": b"calc.exe\x00",
    "single_loadlibrary": b"C:\\Users\\Public\\x.dll\x00",
}

# a stage to serve so stagers run to completion (served framed as the stager expects)
def _rules(stage_path, rc4=False, http_body=None):
    frame = "msf_rc4" if rc4 else "len32"
    cfg = {"tcp": [{"host": "*", "port": "*", "frame": frame, "data_file": stage_path}],
           "accept": [{"port": "*", "frame": frame, "data_file": stage_path}],
           "dns": {"*": "198.51.100.7"}}
    if http_body:
        cfg["http"] = [{"url": ".*", "status": 200, "body_file": http_body}]
    return cfg


def entry(caps, arch="x86", gated=False, net=None, append=None, note=""):
    return {"caps": set(caps), "arch": arch, "gated": gated, "net": net, "append": append, "note": note}


def _msf(stage, httpbody):
    """Ground truth for a Metasploit payload, from its name."""
    def classify(name):
        caps = {"api_hashing"}
        if name.startswith("single_shell") or name == "stage_shell":
            caps |= {"shell", "process_exec"}
        if "bind" in name or "reverse" in name or name.startswith("stager") or "http" in name or "tcp" in name:
            caps |= {"network"}
        if name.startswith("stager") or name == "stage_upexec":
            caps |= {"staging", "network"}
        if name in ("single_exec",):
            caps |= {"process_exec"}
        if name == "single_loadlibrary":
            caps |= {"dll_load"}
        if name in ("migrate", "apc", "remotethread", "single_create_remote_process"):
            caps |= {"injection"}
        if "service" in name:
            caps |= {"service"}
        if name == "stage_upexec":
            caps |= {"process_exec"}
        return caps
    return classify


def build(stage_x86, stage_x64, body_x86, body_x64):
    gt = {}
    msf_names = {
        "single_exec": ["process_exec"], "single_loadlibrary": ["dll_load"],
        "single_shell_bind_tcp": ["shell", "process_exec", "network"],
        "single_shell_reverse_tcp": ["shell", "process_exec", "network"],
        "single_shell_hidden_bind_tcp": ["network"],
        "stage_shell": ["shell", "process_exec"],
        "stage_upexec": ["staging", "network", "process_exec"],
        "single_service_stuff": ["service"],
        "single_create_remote_process": ["injection", "process_exec"],
        "migrate": ["injection", "network"], "apc": ["injection"], "remotethread": ["injection"],
        "createthread": [],
        "stager_bind_tcp_nx": ["network", "staging"], "stager_bind_tcp_rc4": ["network", "staging"],
        "stager_hidden_bind_tcp": ["network", "staging"], "stager_bind_ipknock_tcp": ["network", "staging"],
        "stager_reverse_tcp_nx": ["network", "staging"], "stager_reverse_tcp_rc4": ["network", "staging"],
        "stager_reverse_tcp_nx_allports": ["network", "staging"],
        "stager_reverse_ipv6_tcp_nx": ["network", "staging"],
        "stager_reverse_tcp_dns": ["network", "staging"], "stager_reverse_tcp_rc4_dns": ["network", "staging"],
        "stager_reverse_tcp_dns_connect_only": ["network"],
        "stager_reverse_http": ["network", "staging"], "stager_reverse_https": ["network", "staging"],
        "stager_reverse_winhttp": ["network", "staging"], "stager_reverse_https_proxy": ["network", "staging"],
        "stager_reverse_http_proxy_pstore": ["network", "staging"],
    }
    for name, caps in msf_names.items():
        rc4 = "rc4" in name
        http = "http" in name or "winhttp" in name or "https" in name
        net = _rules(stage_x86, rc4=rc4, http_body=body_x86 if http else None)
        gt[name + ".bin"] = entry(["api_hashing"] + caps, "x86", net=net,
                                  append=APPEND.get(name), note="Metasploit x86 " + name)
        xn = "x64_" + name + ".bin"
        gt[xn] = entry(["api_hashing"] + caps, "x64", net=_rules(stage_x64, rc4=rc4,
                       http_body=body_x64 if http else None), append=APPEND.get(name),
                       note="Metasploit x64 " + name)
    # calc shellcodes
    for n in ("ferrie_w32_calc.bin", "ferrie_win_calc.bin"):
        gt[n] = entry(["api_hashing", "process_exec"], "x86", note="SkyLined/Ferrie calc")
    gt["x64_ferrie_calc.bin"] = entry(["api_hashing", "process_exec"], "x64", note="SkyLined/Ferrie calc x64")
    gt["donut_x86_calc.bin"] = entry(["api_hashing", "process_exec", "dll_load"], "x86",
                                     note="Donut loader (runs a .NET/PE in memory)")
    return gt


BENIGN = {
    "crc32.bin", "strlen.bin", "memcpy.bin", "sort.bin", "math.bin", "base64.bin", "random_bytes.bin",
}
