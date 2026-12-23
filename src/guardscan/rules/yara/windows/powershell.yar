rule powershell_encoded_command {
    meta:
        id = "GS-WIN-010"
        severity = "high"
        category = "obfuscation"
        description = "PowerShell launched with a base64 -EncodedCommand payload"
        action = "Decode the payload (UTF-16LE base64) offline and review"
        platform = "windows"
    strings:
        $enc = /(powershell|pwsh)(\.exe)?["']?\s[^\n]{0,120}\s-(e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s+["']?[A-Za-z0-9+\/]{40,}={0,2}/ ascii wide nocase
    condition:
        $enc
}

rule powershell_download_cradle {
    meta:
        id = "GS-WIN-011"
        severity = "critical"
        category = "dropper"
        description = "Remote script downloaded and executed in memory (IEX download cradle)"
        action = "Quarantine; fetch the remote URL in a sandbox only"
        platform = "windows"
    strings:
        $a = /\b(iex|invoke-expression)\b[^\n]{0,120}(downloadstring|downloaddata|net\.webclient|invoke-webrequest|invoke-restmethod|\biwr\s|\birm\s)/ ascii wide nocase
        $b = /(downloadstring|invoke-webrequest|invoke-restmethod|\biwr\s|\birm\s)[^\n]{0,200}\|\s*(iex|invoke-expression)\b/ ascii wide nocase
    condition:
        any of them
}

rule amsi_bypass {
    meta:
        id = "GS-WIN-012"
        severity = "critical"
        category = "defense-evasion"
        description = "AMSI bypass (amsiInitFailed flag or AmsiScanBuffer patch)"
        action = "Quarantine; AMSI tampering has no legitimate use in scripts"
        platform = "windows"
    strings:
        $utils = "AmsiUtils" ascii wide nocase
        $failed = "amsiInitFailed" ascii wide nocase
        $scan = "AmsiScanBuffer" ascii wide
        $protect = "VirtualProtect" ascii wide
    condition:
        ($utils and $failed) or ($scan and $protect)
}
