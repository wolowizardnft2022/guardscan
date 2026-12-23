# Deobfuscation fixtures (T5.8)

Harmless synthetic samples: every address is in TEST-NET-2 (198.51.100.0/24, RFC 5737), nothing is ever run.
Each one was encoded by a real tool, and the same real tool decoded it back (printing only) to prove the layers are
genuine:

| File | Layers (outer to inner) | Encoded by | Decode check |
|---|---|---|---|
| `gzip_b64.sh` | base64 > gzip > reverse shell | GNU `gzip -9n`, `base64 -w0` (Git Bash) | `base64 -d \| gunzip` |
| `deflate_enc.ps1` | `-EncodedCommand` base64 > UTF-16LE > base64 > raw deflate > download cradle | Python `zlib` (wbits -15); Windows Defender AMSI blocked a pwsh generator script that contained the cradle text | pwsh 7 / .NET `DeflateStream` |
| `atob_charcode.js` | `atob` base64 > `String.fromCharCode` > curl-pipe-shell | Node.js `Buffer` | Node.js |
| `chr_chain.vbs` | `Chr()` chain > hidden PowerShell download | Python | guardscan only |

SHA-256:

```
81a5f174f4d8215342eefa4270cb5590d3c5931e49a5eadda16fec4c923391d3 *gzip_b64.sh
eb45cc572d40b4028b05e2950c40daf90910532f76aec724c286ff059082772b *deflate_enc.ps1
6ee7a18b34a1e1419415c0b26e273cdd033ba0ab9924433d5d036d901a240d83 *atob_charcode.js
143d4a9bb6352476f5dca6132f3ce108b5beda37a6f959d64ffdc78d0ec02c64 *chr_chain.vbs
```
