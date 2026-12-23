rule launch_agent_suspicious_program {
    meta:
        id = "GS-MAC-020"
        severity = "high"
        category = "persistence"
        description = "Launch agent/daemon plist that runs at load from a temp/shared/hidden path or via a downloader"
        action = "launchctl bootout the job, delete the plist, quarantine the program"
        platform = "macos"
    strings:
        $args = "<key>ProgramArguments</key>"
        $load = "<key>RunAtLoad</key>"
        $p1 = /<string>\/(tmp|private\/tmp|Users\/Shared|var\/tmp)\/[^<]+<\/string>/
        $p2 = /<string>[^<]*\/\.[A-Za-z0-9_\-]+\/[^<]+<\/string>/
        $p3 = /<string>[^<]*(curl|osascript|base64\s+-[dD]|python[23]?\s+-c)[^<]*<\/string>/
    condition:
        $args and $load and any of ($p*)
}

rule launch_agent_installer {
    meta:
        id = "GS-MAC-021"
        severity = "medium"
        category = "persistence"
        description = "Code writes a LaunchAgent/LaunchDaemon plist and loads it"
        action = "Confirm the background job is expected"
        platform = "macos"
    strings:
        $dir = /Library\/Launch(Agents|Daemons)\//
        $load = /launchctl\s+(load|bootstrap)\b/
        $ral = "RunAtLoad"
    condition:
        all of them
}
