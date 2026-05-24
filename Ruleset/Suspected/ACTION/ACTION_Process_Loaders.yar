rule process_hollowing_core : score_critical {
    meta:
        author = "yara_lab"
        description = "Suspicious process hollowing / RunPE style behavior"
        type = "ACTION"
    strings:
        $c1 = "CreateProcess" ascii wide nocase
        $c2 = "CREATE_SUSPENDED" ascii wide nocase
        $c3 = "NtUnmapViewOfSection" ascii wide nocase
        $c4 = "ZwUnmapViewOfSection" ascii wide nocase
        $c5 = "WriteProcessMemory" ascii wide nocase
        $c6 = "SetThreadContext" ascii wide nocase
        $c7 = "ResumeThread" ascii wide nocase
    condition:
        1 of ($c1,$c2) and 1 of ($c3,$c4) and $c5 and 1 of ($c6,$c7)
}

rule apc_injection_core : score_critical {
    meta:
        author = "yara_lab"
        description = "Suspicious APC injection behavior"
        type = "ACTION"
    strings:
        $a1 = "QueueUserAPC" ascii wide nocase
        $a2 = "VirtualAllocEx" ascii wide nocase
        $a3 = "WriteProcessMemory" ascii wide nocase
        $a4 = "OpenProcess" ascii wide nocase
        $a5 = "OpenThread" ascii wide nocase
        $a6 = "ResumeThread" ascii wide nocase
    condition:
        $a1 and $a2 and $a3 and 1 of ($a4,$a5,$a6)
}

rule reflective_loader_core : score_generic {
    meta:
        author = "yara_lab"
        description = "Suspicious reflective loader style API set"
        type = "ACTION"
    strings:
        $r1 = "LoadLibraryA" ascii wide nocase
        $r2 = "LoadLibraryW" ascii wide nocase
        $r3 = "GetProcAddress" ascii wide nocase
        $r4 = "VirtualAlloc" ascii wide nocase
        $r5 = "VirtualProtect" ascii wide nocase
        $r6 = "RtlMoveMemory" ascii wide nocase
        $r7 = "FlushInstructionCache" ascii wide nocase
    condition:
        4 of them
}