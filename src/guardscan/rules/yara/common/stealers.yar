rule browser_credential_theft {
    meta:
        id = "GS-COM-010"
        severity = "high"
        category = "stealer"
        description = "Reads browser credential stores together with the master-key decryption material"
        action = "Quarantine; rotate saved browser passwords and session cookies"
        platform = "any"
    strings:
        $login = "Login Data" ascii wide
        $state = "Local State" ascii wide
        $enckey = "encrypted_key" ascii wide
        $dpapi = "CryptUnprotectData" ascii wide
        $ff_logins = "logins.json" ascii wide
        $ff_key = "key4.db" ascii wide
        $ff_nss = /PK11SDR_Decrypt|nss3\.dll|libnss3/ ascii wide
    condition:
        ($login and $state and ($enckey or $dpapi)) or ($ff_logins and $ff_key and $ff_nss)
}

rule crypto_wallet_theft {
    meta:
        id = "GS-COM-011"
        severity = "high"
        category = "stealer"
        description = "Enumerates three or more cryptocurrency wallet stores"
        action = "Quarantine; move funds from wallets present on this machine"
        platform = "any"
    strings:
        $w1 = "wallet.dat" ascii wide
        $w2 = "Electrum" ascii wide
        $w3 = "Exodus" ascii wide
        $w4 = /Ethereum[\\\/]keystore/ ascii wide
        $w5 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide
        $w6 = "Atomic" ascii wide fullword
        $w7 = "bfnaelmomeimhlpmgjnjophhpkkoljpa" ascii wide
        $w8 = /Armory[\\\/]/ ascii wide
    condition:
        3 of them
}

rule discord_token_theft {
    meta:
        id = "GS-COM-012"
        severity = "high"
        category = "stealer"
        description = "Harvests Discord tokens from LevelDB storage"
        action = "Quarantine; reset the Discord password to invalidate tokens"
        platform = "any"
    strings:
        $leveldb = /Local Storage[\\\/]leveldb/ ascii wide
        $discord = "discord" ascii wide nocase
        $prefix = "dQw4w9WgXcQ:" ascii wide
        $token_re = /\[\\w-\]\{24\}\\\.\[\\w-\]\{6\}\\\.\[\\w-\]\{2[57]/ ascii
    condition:
        $leveldb and $discord and ($prefix or $token_re)
}
