rule python_exec_encoded_import {
    meta:
        id = "GS-COM-030"
        severity = "critical"
        category = "obfuscation"
        description = "Python exec of a payload decoded inline via __import__/base64/zlib/marshal"
        action = "Quarantine; decode the payload offline to see what it runs"
        platform = "any"
    strings:
        $a = /exec\s*\(\s*__import__\(\s*["'](base64|zlib|marshal|codecs|lzma|bz2)["']\s*\)\./
        $b = /exec\s*\(\s*(base64\.b(64|32|85)decode|zlib\.decompress|marshal\.loads)\s*\(/
    condition:
        any of them
}

rule js_packed_eval {
    meta:
        id = "GS-COM-031"
        severity = "medium"
        category = "obfuscation"
        description = "JavaScript eval of a packed or base64-decoded payload"
        action = "Unpack offline and review before shipping or running"
        platform = "any"
    strings:
        $packer = "eval(function(p,a,c,k,e," ascii
        $atob = /eval\s*\(\s*atob\s*\(/
        $charcode = /eval\s*\(\s*String\.fromCharCode\s*\(\s*\d+\s*,\s*\d+\s*,\s*\d+/
    condition:
        any of them
}

rule powershell_compressed_loader {
    meta:
        id = "GS-COM-032"
        severity = "critical"
        category = "obfuscation"
        description = "PowerShell base64 + Gzip/Deflate decompression fed into Invoke-Expression"
        action = "Quarantine; decode the embedded blob offline"
        platform = "windows"
    strings:
        $b64 = "FromBase64String" ascii wide nocase
        $gz = /IO\.Compression\.(GzipStream|DeflateStream)/ ascii wide nocase
        $iex = /\b(iex|invoke-expression)\b/ ascii wide nocase
    condition:
        all of them
}

rule dotnet_reflective_load {
    meta:
        id = "GS-COM-033"
        severity = "high"
        category = "obfuscation"
        description = "In-memory .NET assembly load from base64 (fileless loader)"
        action = "Quarantine; decode the assembly offline"
        platform = "windows"
    strings:
        $load = /\[(System\.)?Reflection\.Assembly\]::Load\s*\(/ ascii wide nocase
        $b64 = "FromBase64String" ascii wide nocase
    condition:
        $load and $b64
}
