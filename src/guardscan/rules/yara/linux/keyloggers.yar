rule linux_evdev_keylogger {
    meta:
        id = "GS-LIN-001"
        severity = "high"
        category = "keylogger"
        description = "Raw /dev/input keyboard events read and sent over the network"
        action = "Quarantine; assume typed credentials were captured"
        platform = "linux"
    strings:
        $dev = /\/dev\/input\/(event\d*|by-path|by-id)/
        $ev1 = "struct input_event"
        $ev2 = "EV_KEY"
        $ev3 = "EVIOCGRAB"
        $n1 = /\b(connect|sendto|send)\s*\(/
        $n2 = /curl_easy_perform|socket\.socket\(|requests\.post\(/
    condition:
        // compiled ELF/Mach-O: API/path strings in a binary are capability, not intent (verified FP: Ubuntu snap-bootstrap)
        not (uint32(0) == 0x464C457F or uint32(0) == 0xFEEDFACF or uint32(0) == 0xFEEDFACE or uint32(0) == 0xBEBAFECA) and $dev and any of ($ev*) and any of ($n*)
}

rule x11_keylogger {
    meta:
        id = "GS-LIN-002"
        severity = "high"
        category = "keylogger"
        description = "X11 keyboard capture (xinput test / XQueryKeymap / XRecord) written to file or network"
        action = "Quarantine; assume typed credentials were captured"
        platform = "linux"
    strings:
        $xi = /xinput\s+(--)?test(-xi2)?\s/
        $xq = "XQueryKeymap"
        $xr = "XRecordEnableContext"
        $o1 = /\|\s*(nc|ncat|curl)\b/
        $o2 = />>?\s*\/(tmp|dev\/shm|var\/tmp)\//
        $o3 = /\b(connect|send)\s*\(/
    condition:
        // compiled ELF/Mach-O: API/path strings in a binary are capability, not intent (verified FP: Ubuntu snap-bootstrap)
        not (uint32(0) == 0x464C457F or uint32(0) == 0xFEEDFACF or uint32(0) == 0xFEEDFACE or uint32(0) == 0xBEBAFECA) and any of ($x*) and any of ($o*)
}
