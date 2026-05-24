rule powershell_download_cradle_core : score_suspicious {
    meta:
        author = "yara_lab"
        description = "Suspicious PowerShell download cradle / stager"
        type = "ACTION"
    strings:
        $p1 = "powershell" ascii wide nocase
        $p2 = "DownloadString" ascii wide nocase
        $p3 = "Net.WebClient" ascii wide nocase
        $p4 = "Invoke-Expression" ascii wide nocase
        $p5 = "IEX(" ascii wide nocase
        $p6 = "FromBase64String" ascii wide nocase
        $p7 = "EncodedCommand" ascii wide nocase
    condition:
        $p1 and 3 of ($p2,$p3,$p4,$p5,$p6,$p7)
}

rule hta_powershell_launcher_core : score_suspicious {
    meta:
        author = "yara_lab"
        description = "Suspicious HTA launcher with PowerShell or command execution"
        type = "ACTION"
    strings:
        $h1 = "mshta" ascii wide nocase
        $h2 = "WScript.Shell" ascii wide nocase
        $h3 = "CreateObject(" ascii wide nocase
        $h4 = ".Run(" ascii wide nocase
        $h5 = "powershell" ascii wide nocase
        $h6 = "cmd.exe /c" ascii wide nocase
    condition:
        4 of them
}

rule js_vbs_dropper_core : score_suspicious {
    meta:
        author = "yara_lab"
        description = "Suspicious JS/VBS dropper behavior"
        type = "ACTION"
    strings:
        $j1 = "ActiveXObject" ascii wide nocase
        $j2 = "WScript.Shell" ascii wide nocase
        $j3 = "ADODB.Stream" ascii wide nocase
        $j4 = "SaveToFile" ascii wide nocase
        $j5 = "CreateObject(" ascii wide nocase
    condition:
        4 of them
}