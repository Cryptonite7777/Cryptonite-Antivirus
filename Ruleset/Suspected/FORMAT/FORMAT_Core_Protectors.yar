import "pe"

private rule IsPEFile
{
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550
}

rule protector_themida_vmprotect_core : score_generic {
    meta:
        author = "yara_lab"
        description = "Common strong protector markers"
        type = "FORMAT"
    strings:
        $s1 = ".themida" ascii wide
        $s2 = ".vmp0" ascii wide
        $s3 = ".vmp1" ascii wide
        $s4 = "Themida" ascii wide nocase
        $s5 = "WinLicense" ascii wide nocase
        $s6 = "VMProtect" ascii wide nocase
    condition:
        IsPEFile and 2 of them
}

rule protector_enigma_aspack_core : score_generic {
    meta:
        author = "yara_lab"
        description = "Additional protector/packer markers"
        type = "FORMAT"
    strings:
        $s1 = ".enigma1" ascii wide nocase
        $s2 = ".enigma2" ascii wide nocase
        $s3 = "Enigma protector" ascii wide nocase
        $s4 = ".aspack" ascii wide nocase
        $s5 = "ASPack" ascii wide nocase
    condition:
        IsPEFile and 2 of them
}

rule powershell_obfuscation_core : score_suspicious {
    meta:
        author = "yara_lab"
        description = "Obfuscated PowerShell payload markers"
        type = "FORMAT"
    strings:
        $o1 = "FromBase64String" ascii wide nocase
        $o2 = "System.Text.Encoding" ascii wide nocase
        $o3 = "IO.Compression.GzipStream" ascii wide nocase
        $o4 = "EncodedCommand" ascii wide nocase
        $o5 = "Invoke-Expression" ascii wide nocase
    condition:
        4 of them
}