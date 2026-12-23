rule win_keylogger_with_network {
    meta:
        id = "GS-WIN-001"
        severity = "high"
        category = "keylogger"
        description = "Low-level keyboard hook or key polling plus foreground-window tracking and network APIs"
        action = "Quarantine; assume typed credentials were captured"
        platform = "windows"
    strings:
        $hook = /SetWindowsHookEx[AW]?/ ascii wide
        $poll = /GetAsyncKeyState|GetKeyboardState/ ascii wide
        $fg = "GetForegroundWindow" ascii wide
        $n1 = /InternetOpen[AW]?|HttpSendRequest[AW]?|WinHttpSendRequest/ ascii wide
        $n2 = /WSAStartup|URLDownloadToFile[AW]?/ ascii wide
        $n3 = /smtp\.|SmtpClient|UploadString|UploadFile/ ascii wide
    condition:
        // PE binaries are judged by real import parsing (GS-PE-002); API names in a DLL's string table are not intent
        not uint16(0) == 0x5A4D and ($hook or $poll) and $fg and any of ($n*)
}

rule win_keylogger_translation {
    meta:
        id = "GS-WIN-002"
        severity = "medium"
        category = "keylogger"
        description = "Keyboard hook or polling that translates keystrokes to text together with window titles"
        action = "Review; legitimate only for hotkey or accessibility tools"
        platform = "windows"
    strings:
        $hook = /SetWindowsHookEx[AW]?/ ascii wide
        $poll = "GetAsyncKeyState" ascii wide
        $xlate = /ToUnicode(Ex)?|ToAscii(Ex)?|MapVirtualKey[AW]?/ ascii wide
        $title = /GetWindowText[AW]?/ ascii wide
    condition:
        not uint16(0) == 0x5A4D and ($hook or $poll) and $xlate and $title
}
