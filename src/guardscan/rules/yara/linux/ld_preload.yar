rule ld_so_preload_write {
    meta:
        id = "GS-LIN-010"
        severity = "high"
        category = "persistence"
        description = "Writes to /etc/ld.so.preload (system-wide library injection)"
        action = "Inspect /etc/ld.so.preload and remove unknown entries"
        platform = "linux"
    strings:
        $p = "/etc/ld.so.preload"
        $w = /(>>?\s*\/etc\/ld\.so\.preload|tee\s+(-a\s+)?\/etc\/ld\.so\.preload|fopen\s*\(\s*"\/etc\/ld\.so\.preload"\s*,\s*"[aw])/
    condition:
        $p and $w
}

rule ld_preload_rootkit_hooks {
    meta:
        id = "GS-LIN-011"
        severity = "critical"
        category = "rootkit"
        description = "Userland rootkit pattern: dlsym(RTLD_NEXT) hooks of directory listing plus ld.so.preload"
        action = "Quarantine; boot from trusted media to verify the system"
        platform = "linux"
    strings:
        $p = "ld.so.preload"
        $next = "RTLD_NEXT"
        $dlsym = "dlsym"
        $rd = /\breaddir(64)?\b/
    condition:
        // compiled ELF/Mach-O: API/path strings in a binary are capability, not intent (verified FP: Ubuntu snap-bootstrap)
        not (uint32(0) == 0x464C457F or uint32(0) == 0xFEEDFACF or uint32(0) == 0xFEEDFACE or uint32(0) == 0xBEBAFECA) and all of them
}
