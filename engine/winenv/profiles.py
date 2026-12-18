"""
Fake-machine profiles: which Windows version the sample "runs on", and what
the machine looks like (user, hardware, VM or not, debugger or not, network
behaviour, files and registry keys that exist).

Switching profile is how "replay against a different Windows version"
works: the OS fields in the PEB/KUSER_SHARED_DATA, the loader's module
order, DLL base addresses, GetVersionEx's answer, and the hardware/VM
fingerprint all come from here.
"""

import copy

# Module order quirks are the classic reason old shellcode breaks on newer
# Windows: on XP the 2nd entry of InInitializationOrderModuleList is
# kernel32; from Windows 7 on it's kernelbase.

BASE_MACHINE = {
    "computer_name": "DESKTOP-7Q2K9LM",
    "user_name": "alex",
    "domain": "WORKGROUP",
    "process_name": "explorer.exe",
    "process_path": "C:\\Windows\\explorer.exe",
    "command_line": "C:\\Windows\\explorer.exe",
    "cpu_count": 8,
    "ram_mb": 16384,
    "disk_gb": 512,
    "screen": (1920, 1080),
    "cpu_brand": "Intel(R) Core(TM) i7-9700 CPU @ 3.00GHz",
    "vm": None,                  # None | "vmware" | "virtualbox" | "hyperv"
    "hide_hypervisor_bit": False,  # VM that masks CPUID's hypervisor bit (cpuid still traps)
    "debugger": False,           # PEB.BeingDebugged, NtGlobalFlag, CheckRemoteDebuggerPresent
    "network": "sinkhole",       # "sinkhole": connects succeed and are recorded; "offline": they fail
    "recv_data": "",             # legacy: bytes (latin-1 str) every connection/HTTP response returns
    "net": None,                 # simulated-network scenario (dict or JSON path), see winenv/netsim.py
    "processes": ["System", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
                  "svchost.exe", "svchost.exe", "explorer.exe", "chrome.exe", "OneDrive.exe"],
    "files": {
        "C:\\Windows\\System32\\kernel32.dll": "",
        "C:\\Windows\\System32\\ntdll.dll": "",
        "C:\\Windows\\System32\\cmd.exe": "",
        "C:\\Windows\\explorer.exe": "",
        "C:\\Users\\alex\\Documents\\notes.txt": "shopping list",
    },
    "registry": {
        "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion": {
            "ProductName": "Windows 10 Pro", "CurrentBuild": "19045"},
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run": {
            "OneDrive": "\"C:\\Users\\alex\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe\" /background"},
    },
    "env_vars": {
        "TEMP": "C:\\Users\\alex\\AppData\\Local\\Temp",
        "TMP": "C:\\Users\\alex\\AppData\\Local\\Temp",
        "APPDATA": "C:\\Users\\alex\\AppData\\Roaming",
        "USERPROFILE": "C:\\Users\\alex",
        "USERNAME": "alex",
        "COMPUTERNAME": "DESKTOP-7Q2K9LM",
        "SystemRoot": "C:\\Windows",
        "windir": "C:\\Windows",
        "ProgramFiles": "C:\\Program Files",
    },
    "tick_start_ms": 7 * 3600 * 1000 + 123456,   # uptime: ~7 hours
}

OS = {
    "winxp": {
        "label": "Windows XP SP3 (32-bit)",
        "major": 5, "minor": 1, "build": 2600, "csd": "Service Pack 3",
        "getversionex": (5, 1, 2600),
        "init_order": ["ntdll.dll", "kernel32.dll"],
        "load_order": ["ntdll.dll", "kernel32.dll"],
        "wow64": False,
        "bases": {"ntdll.dll": 0x7C900000, "kernel32.dll": 0x7C800000, "user32.dll": 0x7E410000,
                  "ws2_32.dll": 0x71AB0000, "advapi32.dll": 0x77DD0000, "wininet.dll": 0x3D930000,
                  "urlmon.dll": 0x7E1E0000, "shell32.dll": 0x7C9C0000, "msvcrt.dll": 0x77C10000},
        "product": "Microsoft Windows XP",
    },
    "win7": {
        "label": "Windows 7 SP1 (32-bit)",
        "major": 6, "minor": 1, "build": 7601, "csd": "Service Pack 1",
        "getversionex": (6, 1, 7601),
        "init_order": ["ntdll.dll", "kernelbase.dll", "kernel32.dll"],
        "load_order": ["ntdll.dll", "kernel32.dll", "kernelbase.dll"],
        "wow64": False,
        "bases": {"ntdll.dll": 0x77A30000, "kernel32.dll": 0x76E10000, "kernelbase.dll": 0x75C50000,
                  "user32.dll": 0x76D40000, "ws2_32.dll": 0x76A30000, "advapi32.dll": 0x76B70000,
                  "wininet.dll": 0x76630000, "urlmon.dll": 0x76290000, "shell32.dll": 0x75D70000,
                  "msvcrt.dll": 0x76820000},
        "product": "Windows 7 Professional",
    },
    "win10": {
        "label": "Windows 10 22H2 (WOW64)",
        "major": 10, "minor": 0, "build": 19045, "csd": "",
        # Unmanifested callers of GetVersionEx are told 6.2 since Windows 8.1.
        "getversionex": (6, 2, 9200),
        "init_order": ["ntdll.dll", "kernelbase.dll", "kernel32.dll"],
        "load_order": ["ntdll.dll", "kernel32.dll", "kernelbase.dll"],
        "wow64": True,
        "bases": {"ntdll.dll": 0x77B20000, "kernel32.dll": 0x76A00000, "kernelbase.dll": 0x75F00000,
                  "user32.dll": 0x76490000, "ws2_32.dll": 0x76D30000, "advapi32.dll": 0x76660000,
                  "wininet.dll": 0x74F90000, "urlmon.dll": 0x74C70000, "shell32.dll": 0x75390000,
                  "msvcrt.dll": 0x76B20000},
        "product": "Windows 10 Pro",
    },
    "win11": {
        "label": "Windows 11 23H2 (WOW64)",
        "major": 10, "minor": 0, "build": 22631, "csd": "",
        "getversionex": (6, 2, 9200),
        "init_order": ["ntdll.dll", "kernelbase.dll", "kernel32.dll"],
        "load_order": ["ntdll.dll", "kernel32.dll", "kernelbase.dll"],
        "wow64": True,
        "bases": {"ntdll.dll": 0x77C10000, "kernel32.dll": 0x75A40000, "kernelbase.dll": 0x76140000,
                  "user32.dll": 0x75DA0000, "ws2_32.dll": 0x77080000, "advapi32.dll": 0x76F80000,
                  "wininet.dll": 0x74B10000, "urlmon.dll": 0x74880000, "shell32.dll": 0x76470000,
                  "msvcrt.dll": 0x75F90000},
        "product": "Windows 11 Pro",
    },
}

VM_ARTIFACTS = {
    "vmware": {
        "files": ["C:\\Windows\\System32\\drivers\\vmmouse.sys", "C:\\Windows\\System32\\drivers\\vmhgfs.sys"],
        "registry": {"HKLM\\SOFTWARE\\VMware, Inc.\\VMware Tools": {"InstallPath": "C:\\Program Files\\VMware\\VMware Tools\\"}},
        "processes": ["vmtoolsd.exe", "VGAuthService.exe"],
        "cpuid_vendor": "VMwareVMware",
    },
    "virtualbox": {
        "files": ["C:\\Windows\\System32\\drivers\\VBoxMouse.sys", "C:\\Windows\\System32\\VBoxService.exe"],
        "registry": {"HKLM\\SOFTWARE\\Oracle\\VirtualBox Guest Additions": {"Version": "7.0.12"}},
        "processes": ["VBoxService.exe", "VBoxTray.exe"],
        "cpuid_vendor": "VBoxVBoxVBox",
    },
    "hyperv": {
        "files": [],
        "registry": {"HKLM\\SOFTWARE\\Microsoft\\Virtual Machine\\Guest\\Parameters": {"HostName": "HV-HOST"}},
        "processes": ["vmicsvc.exe"],
        "cpuid_vendor": "Microsoft Hv",
    },
}

PRESETS = {
    # A clean, believable user desktop (the default).
    "workstation": {},
    # The same desktop, but obviously an analysis VM: VM artifacts present,
    # small RAM/disk, few CPUs, analyst tools running.
    "sandbox": {
        "vm": "vmware", "cpu_count": 1, "ram_mb": 2048, "disk_gb": 60,
        "user_name": "sandbox", "computer_name": "MALWARE-PC",
        "extra_processes": ["procmon.exe", "wireshark.exe", "x32dbg.exe"],
    },
    # Debugger attached.
    "debugged": {"debugger": True},
}


def build_profile(os_name="win10", preset="workstation", overrides=None):
    if os_name not in OS:
        raise ValueError("unknown OS profile %r (choose from %s)" % (os_name, ", ".join(OS)))
    if preset not in PRESETS:
        raise ValueError("unknown machine preset %r (choose from %s)" % (preset, ", ".join(PRESETS)))
    p = copy.deepcopy(BASE_MACHINE)
    p.update(copy.deepcopy(PRESETS[preset]))
    if overrides:
        p.update(overrides)
    p["os_name"] = os_name
    p["preset"] = preset
    p["os"] = copy.deepcopy(OS[os_name])
    # Keep the user name consistent in paths and environment.
    if p["user_name"] != "alex":
        u = p["user_name"]
        p["env_vars"] = {k: v.replace("\\alex", "\\" + u) for k, v in p["env_vars"].items()}
        p["env_vars"]["USERNAME"] = u
        p["files"] = {k.replace("\\alex\\", "\\%s\\" % u): v for k, v in p["files"].items()}
    p["env_vars"]["COMPUTERNAME"] = p["computer_name"]
    p["registry"]["HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"] = {
        "ProductName": p["os"]["product"], "CurrentBuild": str(p["os"]["build"])}
    procs = list(p["processes"]) + list(p.pop("extra_processes", []))
    if p["vm"]:
        art = VM_ARTIFACTS[p["vm"]]
        for f in art["files"]:
            p["files"][f] = ""
        p["registry"].update(copy.deepcopy(art["registry"]))
        procs += art["processes"]
    p["processes"] = procs
    return p
