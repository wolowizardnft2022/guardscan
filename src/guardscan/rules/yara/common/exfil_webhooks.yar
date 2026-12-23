rule webhook_exfil_with_collection {
    meta:
        id = "GS-COM-040"
        severity = "high"
        category = "exfiltration"
        description = "Discord/Telegram endpoint together with host, credential or screen collection"
        action = "Quarantine; the webhook owner may already hold the collected data"
        platform = "any"
    strings:
        $discord = /discord(app)?\.com\/api\/webhooks\/\d{17,20}\// ascii wide
        $telegram = /api\.telegram\.org\/bot\d{8,10}:[\w-]{30,}\/send(Document|Message|Photo)/ ascii wide
        $c1 = "api.ipify.org" ascii wide
        $c2 = "getpass.getuser" ascii
        $c3 = "ImageGrab.grab" ascii
        $c4 = "Login Data" ascii wide
        $c5 = /os\.environ\.copy\(\)|dict\(os\.environ\)|process\.env\)/ ascii
        $c6 = "ipinfo.io/json" ascii wide
        $c7 = "screenshot" ascii wide nocase
        $c8 = /\b(GetClipboardData|pyperclip\.paste)\b/ ascii wide
    condition:
        ($discord or $telegram) and any of ($c*)
}

rule oast_callback_domain {
    meta:
        id = "GS-COM-041"
        severity = "medium"
        category = "exfiltration"
        description = "Out-of-band callback domain (interactsh/Burp Collaborator/request bin)"
        action = "Confirm this is an authorised security test; otherwise treat as exfiltration"
        platform = "any"
    strings:
        $a = /[a-z0-9]{10,}\.oast\.(fun|pro|live|site|online|me)/ nocase
        $b = /[a-z0-9]{10,}\.(burpcollaborator\.net|oastify\.com|interact\.sh)/ nocase
        $c = /https?:\/\/[a-z0-9]{6,}\.m\.pipedream\.net/ nocase
    condition:
        any of them
}

rule oast_exfil_with_environment {
    meta:
        id = "GS-COM-042"
        severity = "high"
        category = "exfiltration"
        description = "Request-bin/OAST endpoint combined with environment or host fingerprinting"
        action = "Quarantine; typical of malicious install hooks in packages"
        platform = "any"
    strings:
        $d1 = /\.oast\.(fun|pro|live|site|online|me)/ nocase
        $d2 = /(burpcollaborator\.net|oastify\.com|interact\.sh|webhook\.site|pipedream\.net)/ nocase
        $e1 = /process\.env\b[^\n]{0,40}(JSON\.stringify|\))/
        $e2 = /os\.(hostname|homedir|userInfo)\(\)/
        $e3 = /os\.environ\b/
        $e4 = /\bwhoami\b/
    condition:
        any of ($d*) and any of ($e*)
}
