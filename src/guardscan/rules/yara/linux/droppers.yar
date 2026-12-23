rule pipe_to_shell_raw_ip {
    meta:
        id = "GS-LIN-030"
        severity = "high"
        category = "dropper"
        description = "Script fetched from a bare IP address and piped straight into a shell"
        action = "Do not run; fetch the URL in a sandbox and review"
        platform = "linux,macos"
    strings:
        $x = /(curl|wget)\s[^\n|]{0,200}https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}[^\n|]{0,200}\|\s*(sudo\s+)?(\/bin\/)?(ba|z|da)?sh\b/
    condition:
        $x
}

rule download_chmod_exec_temp {
    meta:
        id = "GS-LIN-031"
        severity = "high"
        category = "dropper"
        description = "Payload downloaded to a temp directory, made executable and run"
        action = "Quarantine the dropped file and the script"
        platform = "linux,macos"
    strings:
        $x = /(curl|wget)\s[^\n]{0,200}\/(tmp|dev\/shm|var\/tmp)\/[^\n]{0,200}(;|&&)\s*chmod\s+(\+x|[0-7]{3,4})\s+\/(tmp|dev\/shm|var\/tmp)\//
    condition:
        $x
}
