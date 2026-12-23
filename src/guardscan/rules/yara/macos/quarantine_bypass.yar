rule gatekeeper_quarantine_bypass {
    meta:
        id = "GS-MAC-030"
        severity = "medium"
        category = "defense-evasion"
        description = "Removes the com.apple.quarantine attribute to skip Gatekeeper checks"
        action = "Verify the binary's signature (codesign -dv) before running it"
        platform = "macos"
    strings:
        $x = /xattr\s+(-[a-z]+\s+)*-[a-z]*d[a-z]*\s+(-[a-z]+\s+)*com\.apple\.quarantine/
    condition:
        $x
}

rule gatekeeper_disabled {
    meta:
        id = "GS-MAC-031"
        severity = "high"
        category = "defense-evasion"
        description = "Gatekeeper disabled system-wide"
        action = "Re-enable with spctl --master-enable; review what was installed"
        platform = "macos"
    strings:
        $a = /spctl\s+--master-disable/
        $b = /spctl\s+--global-disable/
    condition:
        any of them
}
