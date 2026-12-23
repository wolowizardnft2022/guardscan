"""Code-signature verification of files on disk (read-only, offline).

Windows: Authenticode via WinVerifyTrust, embedded signature first, then the system catalogs (most of System32 is
catalog-signed), with the signer's display name from the verified chain. Revocation is not fetched (cache only),
so a scan never goes online. macOS: `codesign --verify`. Other platforms: not available (returns None).
"""

from __future__ import annotations

import ctypes
import struct
import subprocess
import sys
from ctypes import wintypes
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from guardscan.models import Finding, Severity


@dataclass(frozen=True)
class Signature:
    status: str  # "valid" | "unsigned" | "invalid" (contents changed after signing) | "untrusted" (chain/expiry)
    kind: str | None = None  # "embedded" | "catalog" | "codesign"
    signer: str | None = None
    detail: str = ""


def verify(path: Path) -> Signature | None:
    if sys.platform == "win32":
        return _windows(path)
    if sys.platform == "darwin":
        return _macos(path)
    return None


# ---------------------------------------------------------------------------------------------- macOS
def _macos(path: Path) -> Signature | None:
    try:
        proc = subprocess.run(
            ["/usr/bin/codesign", "--verify", "--strict", str(path)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode == 0:
        return Signature("valid", "codesign", _macos_signer(path))
    # Judge the whole message: for a fat binary the last line is just "In architecture: arm64e" (seen on a real
    # macOS 26 runner), and the reason ("invalid signature (code or signature have been modified)") comes before it.
    text = proc.stderr or ""
    reasons = [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("In architecture")]
    if "not signed" in text:
        return Signature("unsigned")
    tampered = any(k in text for k in ("modified", "sealed resource", "invalid signature"))
    return Signature("invalid" if tampered else "untrusted", "codesign", detail=" | ".join(reasons)[:200])


def _macos_signer(path: Path) -> str | None:
    try:
        proc = subprocess.run(
            ["/usr/bin/codesign", "-dvv", str(path)], capture_output=True, text=True, timeout=30, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in proc.stderr.splitlines():
        if line.startswith("Authority="):
            return line.split("=", 1)[1]
    return None


# -------------------------------------------------------------------------------------------- Windows
class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _FileInfo(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pcwszFilePath", wintypes.LPCWSTR),
        ("hFile", wintypes.HANDLE),
        ("pgKnownSubject", ctypes.POINTER(_GUID)),
    ]


class _CatalogInfo(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("dwCatalogVersion", wintypes.DWORD),
        ("pcwszCatalogFilePath", wintypes.LPCWSTR),
        ("pcwszMemberTag", wintypes.LPCWSTR),
        ("pcwszMemberFilePath", wintypes.LPCWSTR),
        ("hMemberFile", wintypes.HANDLE),
        ("pbCalculatedFileHash", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbCalculatedFileHash", wintypes.DWORD),
        ("pcCatalogContext", ctypes.c_void_p),
        ("hCatAdmin", wintypes.HANDLE),
    ]


class _TrustData(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wintypes.DWORD),
        ("fdwRevocationChecks", wintypes.DWORD),
        ("dwUnionChoice", wintypes.DWORD),
        ("pInfo", ctypes.c_void_p),
        ("dwStateAction", wintypes.DWORD),
        ("hWVTStateData", wintypes.HANDLE),
        ("pwszURLReference", wintypes.LPWSTR),
        ("dwProvFlags", wintypes.DWORD),
        ("dwUIContext", wintypes.DWORD),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


class _CatInfoName(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("wszCatalogFile", wintypes.WCHAR * 260)]


class _ProviderSigner(ctypes.Structure):  # CRYPT_PROVIDER_SGNR (leading fields only)
    _fields_ = [
        ("cbStruct", wintypes.DWORD),
        ("sftVerifyAsOf", wintypes.FILETIME),
        ("csCertChain", wintypes.DWORD),
        ("pasCertChain", ctypes.c_void_p),
    ]


class _ProviderCert(ctypes.Structure):  # CRYPT_PROVIDER_CERT (leading fields only)
    _fields_ = [("cbStruct", wintypes.DWORD), ("pCert", ctypes.c_void_p)]


_GENERIC_VERIFY_V2 = _GUID(
    0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE)
)
_WTD_UI_NONE, _WTD_REVOKE_NONE, _WTD_CHOICE_FILE, _WTD_CHOICE_CATALOG = 2, 0, 1, 2
_WTD_STATEACTION_VERIFY, _WTD_STATEACTION_CLOSE = 1, 2
_WTD_CACHE_ONLY_URL_RETRIEVAL, _WTD_REVOCATION_CHECK_NONE = 0x1000, 0x10
_NO_SIGNATURE = {0x800B0100, 0x800B0003, 0x800B0001}  # no signature / unknown subject form / unknown provider
_CERT_NAME_SIMPLE_DISPLAY_TYPE = 4
# Only a digest mismatch proves the bytes changed after signing. Chain/root/expiry errors happen to genuine files:
# 5 real System32 DLLs give CERT_E_CHAINING (0x800B010A) on the embedded signature yet are valid via catalog.
_TAMPERED = frozenset({0x80096010})  # TRUST_E_BAD_DIGEST


@lru_cache(maxsize=1)
def _api() -> tuple[ctypes.WinDLL, ctypes.WinDLL] | None:
    try:
        wintrust = ctypes.WinDLL("wintrust.dll")
        crypt32 = ctypes.WinDLL("crypt32.dll")
    except OSError:
        return None
    wintrust.WinVerifyTrust.restype = ctypes.c_long
    wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(_GUID), ctypes.c_void_p]
    wintrust.CryptCATAdminAcquireContext2.argtypes = [
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    wintrust.CryptCATAdminCalcHashFromFileHandle2.argtypes = [
        wintypes.HANDLE,
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(ctypes.c_ubyte),
        wintypes.DWORD,
    ]
    wintrust.CryptCATAdminEnumCatalogFromHash.restype = wintypes.HANDLE
    wintrust.CryptCATAdminEnumCatalogFromHash.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(ctypes.c_ubyte),
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    wintrust.CryptCATCatalogInfoFromContext.argtypes = [wintypes.HANDLE, ctypes.POINTER(_CatInfoName), wintypes.DWORD]
    wintrust.CryptCATAdminReleaseCatalogContext.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD]
    wintrust.CryptCATAdminReleaseContext.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    wintrust.WTHelperProvDataFromStateData.restype = ctypes.c_void_p
    wintrust.WTHelperProvDataFromStateData.argtypes = [wintypes.HANDLE]
    wintrust.WTHelperGetProvSignerFromChain.restype = ctypes.POINTER(_ProviderSigner)
    wintrust.WTHelperGetProvSignerFromChain.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    crypt32.CertGetNameStringW.restype = wintypes.DWORD
    crypt32.CertGetNameStringW.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.LPWSTR,
        wintypes.DWORD,
    ]
    return wintrust, crypt32


def _trust(choice: int, info: ctypes.Structure) -> tuple[int, str | None]:
    api = _api()
    if api is None:
        return -1, None
    wintrust, crypt32 = api
    data = _TrustData(
        cbStruct=ctypes.sizeof(_TrustData),
        dwUIChoice=_WTD_UI_NONE,
        fdwRevocationChecks=_WTD_REVOKE_NONE,
        dwUnionChoice=choice,
        pInfo=ctypes.cast(ctypes.pointer(info), ctypes.c_void_p),
        dwStateAction=_WTD_STATEACTION_VERIFY,
        dwProvFlags=_WTD_CACHE_ONLY_URL_RETRIEVAL | _WTD_REVOCATION_CHECK_NONE,
    )
    guid = _GENERIC_VERIFY_V2
    code = wintrust.WinVerifyTrust(None, ctypes.byref(guid), ctypes.byref(data)) & 0xFFFFFFFF
    signer = None
    try:
        if code == 0 and data.hWVTStateData:
            signer = _signer_name(wintrust, crypt32, data.hWVTStateData)
    finally:
        data.dwStateAction = _WTD_STATEACTION_CLOSE
        wintrust.WinVerifyTrust(None, ctypes.byref(guid), ctypes.byref(data))
    return code, signer


def _signer_name(wintrust: ctypes.WinDLL, crypt32: ctypes.WinDLL, state: int) -> str | None:
    prov = wintrust.WTHelperProvDataFromStateData(state)
    if not prov:
        return None
    sgnr = wintrust.WTHelperGetProvSignerFromChain(prov, 0, False, 0)
    if not sgnr or not sgnr.contents.csCertChain or not sgnr.contents.pasCertChain:
        return None
    cert = _ProviderCert.from_address(sgnr.contents.pasCertChain)
    buf = ctypes.create_unicode_buffer(256)
    if crypt32.CertGetNameStringW(cert.pCert, _CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, buf, 256) > 1:
        return buf.value
    return None


def _windows(path: Path) -> Signature | None:
    api = _api()
    if api is None:
        return None
    file_info = _FileInfo(cbStruct=ctypes.sizeof(_FileInfo), pcwszFilePath=str(path))
    code, signer = _trust(_WTD_CHOICE_FILE, file_info)
    if code == 0:
        return Signature("valid", "embedded", signer)
    catalog = _catalog(path)
    if catalog is not None and catalog.status == "valid":
        return catalog  # Windows itself accepts a valid catalog signature over a broken embedded one
    if code in _NO_SIGNATURE:
        return catalog or Signature("unsigned")
    status = "invalid" if code in _TAMPERED else "untrusted"
    return Signature(status, "embedded", detail=f"WinVerifyTrust 0x{code:08X}")


def _catalog(path: Path) -> Signature | None:
    import msvcrt

    wintrust, _ = _api()  # type: ignore[misc]
    admin = wintypes.HANDLE()
    if not wintrust.CryptCATAdminAcquireContext2(ctypes.byref(admin), None, "SHA256", None, 0):
        return None
    try:
        with path.open("rb") as fh:
            handle = msvcrt.get_osfhandle(fh.fileno())
            size = wintypes.DWORD(0)
            wintrust.CryptCATAdminCalcHashFromFileHandle2(admin, handle, ctypes.byref(size), None, 0)
            if not size.value:
                return None
            digest = (ctypes.c_ubyte * size.value)()
            if not wintrust.CryptCATAdminCalcHashFromFileHandle2(admin, handle, ctypes.byref(size), digest, 0):
                return None
        cat = wintrust.CryptCATAdminEnumCatalogFromHash(admin, digest, size.value, 0, None)
        if not cat:
            return None
        try:
            name = _CatInfoName(cbStruct=ctypes.sizeof(_CatInfoName))
            if not wintrust.CryptCATCatalogInfoFromContext(cat, ctypes.byref(name), 0):
                return None
            tag = "".join(f"{b:02X}" for b in digest)
            info = _CatalogInfo(
                cbStruct=ctypes.sizeof(_CatalogInfo),
                pcwszCatalogFilePath=name.wszCatalogFile,
                pcwszMemberTag=tag,
                pcwszMemberFilePath=str(path),
                pbCalculatedFileHash=digest,
                cbCalculatedFileHash=size.value,
                hCatAdmin=admin,
            )
            code, signer = _trust(_WTD_CHOICE_CATALOG, info)
        finally:
            wintrust.CryptCATAdminReleaseCatalogContext(admin, cat, 0)
    except OSError:
        return None
    finally:
        wintrust.CryptCATAdminReleaseContext(admin, 0)
    if code == 0:
        return Signature("valid", "catalog", signer)
    status = "invalid" if code in _TAMPERED else "untrusted"
    return Signature(status, "catalog", detail=f"WinVerifyTrust 0x{code:08X}")


# ------------------------------------------------------------------------------------------- policy
# Capability heuristics (imports, section entropy, guardscan's own behaviour YARA rules such as "embeds a
# schtasks /create command"): a validly signed binary is accountable to a certificate holder, so these become INFO.
# Community malware-family rules and hash intelligence are never softened: known signed malware still trips them.
_MACHO_MAGICS = frozenset(
    {
        b"\xca\xfe\xba\xbe",
        b"\xca\xfe\xba\xbf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
    }
)
SOFTENED_ENGINES = frozenset({"pe", "macho", "elf", "yara"})  # "yara" = guardscan's own behaviour rules only;
# community malware-family rules are engine "yara-community" and are never softened.


def has_embedded_signature(data: bytes) -> bool:
    """True if a PE declares an Authenticode blob (security data directory), or a Mach-O slice carries
    LC_CODE_SIGNATURE. Such files are verified even without other findings, so tampering is always caught."""
    if data[:4] in _MACHO_MAGICS:
        from guardscan.binary import macho

        try:
            return any(sl.signed for sl in macho.parse(data))
        except (ValueError, struct.error):
            return False
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    lfanew = int.from_bytes(data[0x3C:0x40], "little")
    opt = lfanew + 24
    if data[lfanew : lfanew + 4] != b"PE\x00\x00" or len(data) < opt + 2:
        return False
    magic = int.from_bytes(data[opt : opt + 2], "little")
    base = opt + (96 if magic == 0x10B else 112 if magic == 0x20B else -1)
    if base < opt:
        return False
    entry = data[base + 4 * 8 : base + 4 * 8 + 8]
    return len(entry) == 8 and int.from_bytes(entry[4:], "little") > 0


def apply(path: Path, display: str, data: bytes, findings: list[Finding]) -> list[Finding]:
    """Verify the on-disk file's signature when it can change the verdict, and adjust findings accordingly."""
    flagged = [f for f in findings if f.engine in SOFTENED_ENGINES and f.severity.rank >= Severity.MEDIUM.rank]
    if not flagged and not has_embedded_signature(data):
        return findings
    sig = verify(path)
    if sig is None or sig.status in ("unsigned", "untrusted"):
        return findings  # untrusted (chain/expiry): neither softened nor alarmed
    if sig.status == "invalid":
        return [
            *findings,
            Finding(
                path=display,
                rule_id="GS-SIG-001",
                severity=Severity.HIGH,
                category="tampering",
                engine="signature",
                offset=0,
                evidence=sig.detail,
                reason=f"Code signature ({sig.kind}) does not match the file's contents: modified after signing",
                action="Treat as untrusted; compare against a known-good copy",
            ),
        ]
    signer = sig.signer or "unknown signer"
    return [
        f.model_copy(
            update={
                "severity": Severity.INFO,
                "reason": f"{f.reason} [validly {sig.kind}-signed by {signer}: capability, not intent]",
            }
        )
        if f in flagged
        else f
        for f in findings
    ]
