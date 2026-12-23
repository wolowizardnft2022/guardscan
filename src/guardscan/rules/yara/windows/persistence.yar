rule run_key_suspicious_payload {
    meta:
        id = "GS-WIN-020"
        severity = "high"
        category = "persistence"
        description = "Run/RunOnce autostart key pointing to a hidden or LOLBin payload"
        action = "Remove the autostart value and quarantine the referenced payload"
        platform = "windows"
    strings:
        $run = /CurrentVersion\\{1,2}Run(Once)?\b/ ascii wide nocase
        $p1 = /powershell[^\n]{0,60}-w(indowstyle)?\s+h(idden)?\b/ ascii wide nocase
        $p2 = /\b(mshta|regsvr32|rundll32|wscript|cscript)(\.exe)?\s[^\n]{0,120}(%(appdata|temp|public)%|\\appdata\\|\\temp\\|https?:\/\/)/ ascii wide nocase
        $p3 = /%(appdata|temp|public)%\\[^\n]{1,80}\.(exe|vbs|js|ps1|bat|scr)/ ascii wide nocase
    condition:
        not uint16(0) == 0x5A4D and $run and any of ($p*)
}

rule scheduled_task_persistence {
    meta:
        id = "GS-WIN-021"
        severity = "high"
        category = "persistence"
        description = "Scheduled task created on logon/interval running a script host or user-writable payload"
        action = "Delete the task (schtasks /delete) and quarantine its payload"
        platform = "windows"
    strings:
        $create = /schtasks(\.exe)?\s+\/create\b/ ascii wide nocase
        $trigger = /\/sc\s+(onlogon|minute|onstart|onidle)\b/ ascii wide nocase
        $p1 = /\b(powershell|mshta|wscript|cscript|rundll32|regsvr32)\b/ ascii wide nocase
        $p2 = /(%appdata%|%temp%|\\appdata\\|\\temp\\|%public%)/ ascii wide nocase
    condition:
        $create and $trigger and any of ($p*)
}

rule wmi_event_subscription {
    meta:
        id = "GS-WIN-022"
        severity = "high"
        category = "persistence"
        description = "WMI permanent event subscription (filter + command consumer + binding)"
        action = "Remove the WMI subscription objects; quarantine the script"
        platform = "windows"
    strings:
        $f = "__EventFilter" ascii wide
        $c = "CommandLineEventConsumer" ascii wide
        $b = "__FilterToConsumerBinding" ascii wide
    condition:
        // scripts/MOF only: WMI's own DLLs and repository contain these class names by design
        not uint16(0) == 0x5A4D and filesize < 5MB and all of them
}

rule defender_tampering {
    meta:
        id = "GS-WIN-023"
        severity = "high"
        category = "defense-evasion"
        description = "Microsoft Defender exclusions added or real-time protection disabled"
        action = "Revert Defender settings (Get-MpPreference) and quarantine the script"
        platform = "windows"
    strings:
        $excl = /Add-MpPreference\s[^\n]{0,80}-Exclusion(Path|Process|Extension)/ ascii wide nocase
        $off = /Set-MpPreference\s[^\n]{0,80}-Disable(RealtimeMonitoring|IOAVProtection|BehaviorMonitoring)\s+(\$true|1)/ ascii wide nocase
    condition:
        any of them
}

rule shadow_copy_deletion {
    meta:
        id = "GS-WIN-024"
        severity = "critical"
        category = "ransomware"
        description = "Volume shadow copies or recovery disabled (ransomware preparation)"
        action = "Quarantine immediately and isolate the machine"
        platform = "windows"
    strings:
        $vss = /vssadmin(\.exe)?\s+delete\s+shadows\s+(\/all|\/for=\S+)\s+\/quiet/ ascii wide nocase
        $wmic = /wmic(\.exe)?\s+shadowcopy\s+delete/ ascii wide nocase
        $bcd = /bcdedit(\.exe)?\s[^\n]{0,40}recoveryenabled\s+no/ ascii wide nocase
        $wbadmin = /wbadmin(\.exe)?\s+delete\s+catalog\s+-quiet/ ascii wide nocase
    condition:
        any of them
}
