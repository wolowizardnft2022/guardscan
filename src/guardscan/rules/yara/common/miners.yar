rule stratum_mining_pool {
    meta:
        id = "GS-COM-020"
        severity = "medium"
        category = "miner"
        description = "Stratum mining-pool URL"
        action = "Confirm cryptocurrency mining is intended on this machine"
        platform = "any"
    strings:
        $s = /stratum\+(tcp|ssl|tls):\/\/[A-Za-z0-9.\-]+:\d{2,5}/ nocase
    condition:
        $s
}

rule xmrig_style_miner {
    meta:
        id = "GS-COM-021"
        severity = "high"
        category = "miner"
        description = "XMRig-style miner configuration or arguments"
        action = "Quarantine unless mining is explicitly authorised"
        platform = "any"
    strings:
        $donate = /["-]-?donate-level/
        $algo1 = "randomx" nocase
        $algo2 = "cryptonight" nocase
        $xmrig = "xmrig" nocase
        $wallet = /\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b/
    condition:
        ($donate and any of ($algo*)) or ($xmrig and $wallet)
}

rule browser_cryptojacker {
    meta:
        id = "GS-COM-022"
        severity = "high"
        category = "miner"
        description = "In-browser cryptojacking library"
        action = "Remove the script; check how it was injected"
        platform = "any"
    strings:
        $a = "CoinHive.Anonymous" ascii
        $b = "coinhive.min.js" ascii nocase
        $c = "CryptoLoot.Anonymous" ascii
        $d = "deepMiner.Anonymous" ascii
    condition:
        any of them
}
