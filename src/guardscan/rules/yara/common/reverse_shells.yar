rule bash_dev_tcp_reverse_shell {
    meta:
        id = "GS-COM-001"
        severity = "critical"
        category = "reverse-shell"
        description = "Interactive shell redirected to /dev/tcp (bash reverse shell)"
        action = "Quarantine; check for outbound connections to the embedded host"
        platform = "linux,macos"
    strings:
        $tcp = /\/dev\/(tcp|udp)\/[A-Za-z0-9.\-]+\/\d{1,5}/
        $interactive = /\b(ba|z)?sh\s+-i\b/
        $redir = /[0-9]?>&\s?[0-9]|0<&[0-9]+/
    condition:
        $tcp and ($interactive or $redir)
}

rule python_reverse_shell_oneliner {
    meta:
        id = "GS-COM-002"
        severity = "critical"
        category = "reverse-shell"
        description = "Socket connected and duplicated onto stdio before spawning a shell"
        action = "Quarantine; check for outbound connections to the embedded host"
        platform = "any"
    strings:
        $sock = "socket.socket(" ascii
        $connect = ".connect((" ascii
        $dup2 = "os.dup2(" ascii
        $spawn1 = "pty.spawn(" ascii
        $spawn2 = /subprocess\.(call|Popen|run)\(\s*\[\s*["']\/bin\/(ba)?sh["']/
        $spawn3 = /os\.exec[lv]p?e?\(\s*["']\/bin\/(ba)?sh["']/
    condition:
        $sock and $connect and $dup2 and any of ($spawn*)
}

rule netcat_exec_reverse_shell {
    meta:
        id = "GS-COM-003"
        severity = "critical"
        category = "reverse-shell"
        description = "netcat/socat wired to a shell (bind or reverse shell)"
        action = "Quarantine; check for listening or outbound sockets"
        platform = "linux,macos"
    strings:
        $nc_e = /\bn(c|cat|etcat)\b[^\n]{0,80}\s-[ec]\s+\/bin\/(ba|z)?sh\b/
        $ncat_exec = /\bncat\b[^\n]{0,80}--(sh-)?exec\b/
        $fifo = /mkfifo\s+\S+[^\n]{0,120}\|\s*n(c|cat)\s+[^\n]{0,60}\d{2,5}/
        $socat = /\bsocat\b[^\n]{0,120}exec:["']?\/bin\/(ba|z)?sh/ nocase
    condition:
        any of them
}

rule powershell_tcpclient_reverse_shell {
    meta:
        id = "GS-COM-004"
        severity = "critical"
        category = "reverse-shell"
        description = "PowerShell TCPClient stream piped into Invoke-Expression"
        action = "Quarantine; check for outbound connections to the embedded host"
        platform = "windows"
    strings:
        $tcp = "Net.Sockets.TCPClient" ascii wide nocase
        $stream = "GetStream()" ascii wide nocase
        $iex = /\b(iex|invoke-expression)\b/ nocase
    condition:
        all of them
}

rule php_reverse_shell {
    meta:
        id = "GS-COM-005"
        severity = "critical"
        category = "reverse-shell"
        description = "PHP fsockopen handed to a shell process"
        action = "Quarantine; check web root for other implants"
        platform = "any"
    strings:
        $sock = "fsockopen(" ascii nocase
        $shell1 = /(proc_open|shell_exec|exec|system|passthru|popen)\s*\(\s*["']\/bin\/(ba)?sh/ nocase
        $shell2 = /(proc_open|popen)\s*\(\s*["'](cmd(\.exe)?|\/bin\/(ba)?sh)( -i)?["']/ nocase
    condition:
        $sock and any of ($shell*)
}
