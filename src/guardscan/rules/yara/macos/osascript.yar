rule applescript_password_prompt {
    meta:
        id = "GS-MAC-010"
        severity = "high"
        category = "stealer"
        description = "AppleScript dialog asking for a password with hidden input (credential phishing)"
        action = "Quarantine; change the macOS login password if it was entered"
        platform = "macos"
    strings:
        $dialog = /display dialog[^\n]{0,300}default answer\s*\\?"\\?"[^\n]{0,200}with hidden answer/ nocase
        $pw = "password" nocase
    condition:
        $dialog and $pw
}

rule macos_keychain_dump {
    meta:
        id = "GS-MAC-011"
        severity = "high"
        category = "stealer"
        description = "Keychain dump or browser Safe Storage key extraction"
        action = "Quarantine; rotate passwords stored in the login keychain"
        platform = "macos"
    strings:
        $dump = /security\s+dump-keychain\b/
        $safe = /security\s+find-generic-password\s[^\n]{0,80}(Chrome|Brave|Edge|Opera) Safe Storage/
    condition:
        any of them
}
