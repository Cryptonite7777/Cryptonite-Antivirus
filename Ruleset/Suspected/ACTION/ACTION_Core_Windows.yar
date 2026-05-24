rule inject_thread : score_critical {
    meta:
        author = "x0r"
        description = "Code injection with CreateRemoteThread in a remote process"
        version = "0.1"
    strings:
        $c1 = "OpenProcess"
        $c2 = "VirtualAllocEx"
        $c3 = "NtWriteVirtualMemory"
        $c4 = "WriteProcessMemory"
        $c5 = "CreateRemoteThread"
        $c6 = "CreateThread"
        $c7 = "OpenProcess"
    condition:
        $c1 and $c2 and ($c3 or $c4) and ($c5 or $c6 or $c7)
}

rule create_service : score_suspicious {
    meta:
        author = "x0r"
        description = "Create a windows service"
        version = "0.2"
    strings:
        $f1 = "Advapi32.dll" nocase
        $c1 = "CreateService"
        $c2 = "ControlService"
        $c3 = "StartService"
        $c4 = "QueryServiceStatus"
    condition:
        all of them
}

rule ThreadControl__Context : AntiDebug ThreadControl score_suspicious {
    meta:
        weight = 1
        Author = "naxonez"
        reference = "https://github.com/naxonez/yaraRules/blob/master/AntiDebugging.yara"
    strings:
        $ = "SetThreadContext"
    condition:
        any of them
}