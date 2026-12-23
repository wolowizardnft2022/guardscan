rule systemd_unit_temp_exec {
    meta:
        id = "GS-LIN-020"
        severity = "high"
        category = "persistence"
        description = "systemd unit executing a binary from a world-writable temp directory"
        action = "systemctl disable the unit, delete it, quarantine the binary"
        platform = "linux"
    strings:
        $x = /ExecStart(Pre|Post)?\s*=\s*-?\/(tmp|dev\/shm|var\/tmp)\//
    condition:
        $x
}

rule cron_injection {
    meta:
        id = "GS-LIN-021"
        severity = "high"
        category = "persistence"
        description = "Crontab rewritten to add a downloader, reverse shell or temp-dir payload"
        action = "Review crontab -l for all users and remove the entry"
        platform = "linux,macos"
    strings:
        $c1 = /crontab\s+-l[^\n]{0,80}(\||;)[^\n]{0,200}crontab\s+-/
        $c2 = /@reboot\s+[^\n]{0,200}/
        $c3 = /\/etc\/cron\.(d|hourly|daily)\//
        $p1 = /(curl|wget)\s[^\n]{0,200}\|\s*(ba)?sh/
        $p2 = /\/dev\/tcp\//
        $p3 = /base64\s+(-d|--decode)/
        $p4 = /\/(tmp|dev\/shm|var\/tmp)\/\.?[A-Za-z0-9_\-]+/
    condition:
        any of ($c*) and any of ($p*)
}

rule shell_profile_backdoor {
    meta:
        id = "GS-LIN-022"
        severity = "high"
        category = "persistence"
        description = "Downloader, reverse shell or decoder appended to a shell startup file"
        action = "Inspect the named startup file and remove the injected line"
        platform = "linux,macos"
    strings:
        $x = /(curl|wget|\/dev\/tcp|base64\s+-d|nohup|\bnc\s)[^\n]{0,200}>>\s*["']?(~|\$HOME|\$\{HOME\})\/\.(bashrc|zshrc|profile|bash_profile|zprofile|zshenv)/
    condition:
        $x
}

rule ssh_authorized_keys_injection {
    meta:
        id = "GS-LIN-023"
        severity = "high"
        category = "persistence"
        description = "Hardcoded SSH public key appended to authorized_keys"
        action = "Remove the key from ~/.ssh/authorized_keys and audit SSH logins"
        platform = "linux,macos"
    strings:
        $x = /echo\s+["']?ssh-(rsa|ed25519|ecdsa-sha2-nistp256)\s+[A-Za-z0-9+\/]{40,}[^\n]{0,200}>>\s*[^\n]{0,60}authorized_keys/
    condition:
        $x
}
