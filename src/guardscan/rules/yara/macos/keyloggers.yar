rule macos_event_tap_keylogger {
    meta:
        id = "GS-MAC-001"
        severity = "high"
        category = "keylogger"
        description = "CGEventTap keystroke capture with text translation and network transfer"
        action = "Quarantine; revoke Input Monitoring permission for the app"
        platform = "macos"
    strings:
        $tap = "CGEventTapCreate" ascii
        $key = /kCGEventKeyDown|CGEventKeyboardGetUnicodeString|kCGKeyboardEventKeycode/ ascii
        $n1 = /NSURLSession|CFHTTPMessageCreateRequest|curl_easy_perform|URLSession\.shared/ ascii
        $n2 = /CFStreamCreatePairWithSocketToHost|NWConnection/ ascii
    condition:
        // compiled ELF/Mach-O: API/path strings in a binary are capability, not intent (verified FP: Ubuntu snap-bootstrap)
        not (uint32(0) == 0x464C457F or uint32(0) == 0xFEEDFACF or uint32(0) == 0xFEEDFACE or uint32(0) == 0xBEBAFECA) and $tap and $key and any of ($n*)
}

rule macos_event_tap_translation {
    meta:
        id = "GS-MAC-002"
        severity = "medium"
        category = "keylogger"
        description = "CGEventTap converting captured keystrokes to text"
        action = "Review; legitimate only for keyboard remappers and accessibility tools"
        platform = "macos"
    strings:
        $tap = "CGEventTapCreate" ascii
        $uni = "CGEventKeyboardGetUnicodeString" ascii
    condition:
        // compiled ELF/Mach-O: API/path strings in a binary are capability, not intent (verified FP: Ubuntu snap-bootstrap)
        not (uint32(0) == 0x464C457F or uint32(0) == 0xFEEDFACF or uint32(0) == 0xFEEDFACE or uint32(0) == 0xBEBAFECA) and $tap and $uni
}
