#!/usr/bin/env python3
"""Fetch only stock recovery.img via Samsung FUS or direct HTTPS ZIP Range streaming.

Never downloads the full 10-15 GiB firmware archive: parses the ZIP/ZIP64 central
directory over HTTP Range, streams AP_*.tar[.md5] only until recovery.img[.lz4]
is extracted, stops before super.img.lz4, and decompresses .lz4 to raw recovery.img.
"""
from __future__ import annotations

import argparse
import http.client
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import types
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
import zlib


def _ensure_crypto_aes():
    """Use pycryptodome when available, otherwise provide an openssl CLI fallback."""
    try:
        from Crypto.Cipher import AES  # noqa: F401
        return AES
    except ImportError:
        class _OpenSSLAES:
            MODE_ECB = 1
            MODE_CBC = 2

            def __init__(self, key: bytes, mode: int, iv: bytes | None = None):
                self.key = key
                self.mode = mode
                self.iv = iv

            def _run(self, data: bytes, encrypt: bool) -> bytes:
                bits = "128" if len(self.key) == 16 else "256"
                alg = f"-aes-{bits}-{'ecb' if self.mode == self.MODE_ECB else 'cbc'}"
                cmd = ["openssl", "enc", alg, "-e" if encrypt else "-d", "-nopad", "-K", self.key.hex()]
                if self.mode == self.MODE_CBC:
                    if not self.iv:
                        raise ValueError("CBC mode requires an IV")
                    cmd += ["-iv", self.iv.hex()]
                return subprocess.check_output(cmd, input=data)

            def decrypt(self, data: bytes) -> bytes:
                return self._run(data, False)

            def encrypt(self, data: bytes) -> bytes:
                return self._run(data, True)

            @classmethod
            def new(cls, key: bytes, mode: int, iv: bytes | None = None):
                return cls(key, mode, iv)

        crypto_mod = types.ModuleType("Crypto")
        cipher_mod = types.ModuleType("Crypto.Cipher")
        aes_mod = types.ModuleType("Crypto.Cipher.AES")
        aes_mod.AES = _OpenSSLAES
        aes_mod.MODE_ECB = _OpenSSLAES.MODE_ECB
        aes_mod.MODE_CBC = _OpenSSLAES.MODE_CBC
        aes_mod.new = _OpenSSLAES.new
        cipher_mod.AES = aes_mod
        crypto_mod.Cipher = cipher_mod
        sys.modules["Crypto"] = crypto_mod
        sys.modules["Crypto.Cipher"] = cipher_mod
        sys.modules["Crypto.Cipher.AES"] = aes_mod
        return _OpenSSLAES


def _decompress_lz4(src_path: Path, dst_path: Path) -> None:
    tmp = dst_path.with_suffix(dst_path.suffix + ".part")
    try:
        with src_path.open("rb") as src, tmp.open("wb") as out:
            proc = subprocess.run(["lz4", "-dc"], stdin=src, stdout=out)
            if proc.returncode != 0:
                raise ValueError(f"lz4 decompression failed for {src_path.name}")
        tmp.replace(dst_path)
    finally:
        tmp.unlink(missing_ok=True)


def _validate_recovery_magic(path: Path) -> None:
    with path.open("rb") as fh:
        magic = fh.read(8)
    if magic != b"ANDROID!":
        raise ValueError(f"Extracted recovery image has invalid magic {magic!r}: {path}")


def _parse_zip_cd(read_plain, total_size: int) -> list[dict]:
    tail_len = min(total_size, 65536 + 256)
    tail_start = max(0, (total_size - tail_len) & ~15)
    tail, plain_size = read_plain(tail_start, total_size - 1)
    eocd_pos = -1
    search = len(tail) - 22
    while search >= 0:
        idx = tail.rfind(b"PK\x05\x06", 0, search + 4)
        if idx < 0:
            break
        if idx + 22 <= len(tail):
            comment_len = struct.unpack_from("<H", tail, idx + 20)[0]
            if idx + 22 + comment_len == len(tail):
                eocd_pos = idx
                break
        search = idx - 1
    if eocd_pos < 0:
        raise ValueError("ZIP EOCD signature not found in archive tail")

    cd_size, cd_offset = struct.unpack_from("<II", tail, eocd_pos + 12)
    if cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
        loc_pos = eocd_pos - 20
        if loc_pos < 0 or tail[loc_pos:loc_pos + 4] != b"PK\x06\x07":
            raise ValueError("Missing ZIP64 EOCD locator")
        z64_off = struct.unpack_from("<Q", tail, loc_pos + 8)[0]
        if z64_off >= tail_start and z64_off - tail_start + 56 <= len(tail):
            z64 = tail[z64_off - tail_start:z64_off - tail_start + 56]
        else:
            z64, _ = read_plain(z64_off, z64_off + 55)
        if len(z64) < 56 or z64[:4] != b"PK\x06\x06":
            raise ValueError("Invalid ZIP64 EOCD record")
        cd_size, cd_offset = struct.unpack_from("<QQ", z64, 40)

    if cd_size <= 0 or cd_size > (16 << 20) or cd_offset + cd_size > plain_size:
        raise ValueError(f"Invalid central directory bounds: offset={cd_offset}, size={cd_size}")
    if cd_offset >= tail_start and cd_offset - tail_start + cd_size <= len(tail):
        cd = tail[cd_offset - tail_start:cd_offset - tail_start + cd_size]
    else:
        cd, _ = read_plain(cd_offset, cd_offset + cd_size - 1)

    entries = []
    pos = 0
    while pos + 46 <= len(cd):
        if cd[pos:pos + 4] != b"PK\x01\x02":
            break
        (flag, compress_type, crc, comp_size, uncomp_size,
         fname_len, extra_len, comment_len, local_off) = struct.unpack_from("<HH4xIIIHHH8xI", cd, pos + 8)
        if flag & 0x1:
            raise ValueError("Encrypted ZIP entry is not supported")
        name_start = pos + 46
        name_end = name_start + fname_len
        extra_end = name_end + extra_len
        pos = extra_end + comment_len
        filename = cd[name_start:name_end].decode("utf-8", errors="surrogateescape")
        extra = cd[name_end:extra_end]
        if uncomp_size == 0xFFFFFFFF or comp_size == 0xFFFFFFFF or local_off == 0xFFFFFFFF:
            ep = 0
            while ep + 4 <= len(extra):
                hid, hsz = struct.unpack_from("<HH", extra, ep)
                ep += 4
                if hid == 0x0001 and ep + hsz <= len(extra):
                    zp = ep
                    end_z64 = ep + hsz
                    if uncomp_size == 0xFFFFFFFF:
                        uncomp_size = struct.unpack_from("<Q", extra, zp)[0]
                        zp += 8
                    if comp_size == 0xFFFFFFFF:
                        comp_size = struct.unpack_from("<Q", extra, zp)[0]
                        zp += 8
                    if local_off == 0xFFFFFFFF:
                        local_off = struct.unpack_from("<Q", extra, zp)[0]
                        zp += 8
                    break
                ep += hsz
        entries.append({
            "filename": filename,
            "is_dir": filename.endswith("/"),
            "compress_type": compress_type,
            "crc": crc,
            "comp_size": comp_size,
            "uncomp_size": uncomp_size,
            "local_offset": local_off,
        })
    return entries


def extract_recovery_from_zip_stream(
    read_plain,
    total_size: int,
    out_path: Path,
    *,
    chunk_bytes: int = 32 << 20,
    member_name: str = "recovery.img",
) -> Path:
    """Stream-extract recovery.img or vendor_boot.img (and .lz4) from a remote ZIP/FUS archive."""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    want_names = (member_name.lower(), f"{member_name.lower()}.lz4")
    expected_magic = b"VNDRBOOT" if member_name.lower() == "vendor_boot.img" else b"ANDROID!"
    entries = _parse_zip_cd(read_plain, total_size)

    # Direct target image(.lz4) inside ZIP root (if user passed an image-only ZIP)
    for entry in entries:
        base = Path(entry["filename"]).name.lower()
        if not entry["is_dir"] and base in want_names:
            lh_off = entry["local_offset"]
            lh, _ = read_plain(lh_off, lh_off + 29)
            lf_name_len, lf_extra_len = struct.unpack_from("<HH", lh, 26)
            data_off = lh_off + 30 + lf_name_len + lf_extra_len
            raw_path = out_path.with_suffix(".raw.part")
            try:
                decomp = zlib.decompressobj(-15) if entry["compress_type"] == zipfile.ZIP_DEFLATED else None
                pos, end = data_off, data_off + entry["comp_size"]
                with raw_path.open("wb") as fh:
                    while pos < end:
                        slice_end = min(pos + chunk_bytes - 1, end - 1)
                        raw, _ = read_plain(pos, slice_end)
                        pos = slice_end + 1
                        fh.write(decomp.decompress(raw) if decomp else raw)
                    if decomp:
                        fh.write(decomp.flush())
                if base.endswith(".lz4"):
                    _decompress_lz4(raw_path, out_path)
                    raw_path.unlink(missing_ok=True)
                else:
                    raw_path.replace(out_path)
                if out_path.read_bytes()[:8] != expected_magic:
                    raise ValueError(f"Invalid {member_name} magic in {out_path.name}")
                return out_path
            finally:
                raw_path.unlink(missing_ok=True)

    ap_entries = [
        e for e in entries
        if not e["is_dir"]
        and Path(e["filename"]).name.startswith("AP_")
        and Path(e["filename"]).name.endswith((".tar", ".tar.md5"))
    ]
    if not ap_entries:
        raise ValueError("No AP_*.tar[.md5] or recovery.img found inside firmware ZIP")
    ap = ap_entries[0]
    lh_off = ap["local_offset"]
    lh, _ = read_plain(lh_off, lh_off + 29)
    if len(lh) < 30 or lh[:4] != b"PK\x03\x04":
        raise ValueError(f"Invalid local ZIP header for {ap['filename']}")
    lf_name_len, lf_extra_len = struct.unpack_from("<HH", lh, 26)
    data_off = lh_off + 30 + lf_name_len + lf_extra_len
    total_streamed = 0

    with tempfile.TemporaryDirectory(prefix="fus-rec-") as tmp:
        raw_path = Path(tmp) / "recovery.part"
        found_name = None

        if ap["compress_type"] == zipfile.ZIP_STORED:
            pos = 0
            while pos + 512 <= ap["uncomp_size"]:
                hdr, _ = read_plain(data_off + pos, data_off + pos + 511)
                total_streamed += len(hdr)
                if hdr == b"\x00" * 512:
                    break
                ti = tarfile.TarInfo.frombuf(hdr, encoding="utf-8", errors="surrogateescape")
                padded = (ti.size + 511) & ~511
                if ti.isfile() and Path(ti.name).name.lower() in want_names:
                    found_name = Path(ti.name).name
                    with raw_path.open("wb") as fh:
                        cur, rem = data_off + pos + 512, ti.size
                        while rem > 0:
                            take = min(chunk_bytes, rem)
                            data, _ = read_plain(cur, cur + take - 1)
                            fh.write(data)
                            total_streamed += len(data)
                            cur += len(data)
                            rem -= len(data)
                    break
                pos += 512 + padded
        elif ap["compress_type"] == zipfile.ZIP_DEFLATED:
            decomp = zlib.decompressobj(-15)
            pos, end = data_off, data_off + ap["comp_size"]
            buf = bytearray()
            skip = 0
            active_fh = None
            active_left = 0
            try:
                while pos < end or buf:
                    if pos < end:
                        slice_end = min(pos + chunk_bytes - 1, end - 1)
                        raw, _ = read_plain(pos, slice_end)
                        total_streamed += len(raw)
                        pos = slice_end + 1
                        dec = decomp.decompress(raw)
                        if pos >= end:
                            dec += decomp.flush()
                    else:
                        dec = b""
                    if dec:
                        buf.extend(dec)
                    while buf:
                        if active_fh is not None:
                            take = min(active_left, len(buf))
                            active_fh.write(buf[:take])
                            del buf[:take]
                            active_left -= take
                            if active_left == 0:
                                active_fh.close()
                                active_fh = None
                                pos = end
                                buf.clear()
                                break
                            continue
                        if skip > 0:
                            drop = min(skip, len(buf))
                            del buf[:drop]
                            skip -= drop
                            continue
                        if len(buf) < 512:
                            break
                        hdr = bytes(buf[:512])
                        del buf[:512]
                        if hdr == b"\x00" * 512:
                            pos = end
                            buf.clear()
                            break
                        ti = tarfile.TarInfo.frombuf(hdr, encoding="utf-8", errors="surrogateescape")
                        padded = (ti.size + 511) & ~511
                        if ti.isfile() and Path(ti.name).name.lower() in want_names:
                            found_name = Path(ti.name).name
                            active_fh = raw_path.open("wb")
                            active_left = ti.size
                        else:
                            skip = padded
                    if found_name and active_fh is None and not raw_path.is_file():
                        break
                    if found_name and active_fh is None and pos >= end:
                        break
            finally:
                if active_fh is not None:
                    active_fh.close()
        else:
            raise ValueError(f"Unsupported ZIP compression type {ap['compress_type']}")

        if not found_name or not raw_path.is_file():
            raise ValueError(f"{member_name} not found inside AP archive")
        if found_name.lower().endswith(".lz4"):
            _decompress_lz4(raw_path, out_path)
        else:
            shutil.copyfile(raw_path, out_path)

    if out_path.read_bytes()[:8] != expected_magic:
        raise ValueError(f"Invalid {member_name} magic in {out_path.name}")
    print(
        f"Extracted {out_path.name} ({out_path.stat().st_size / (1024 ** 2):.1f} MiB) "
        f"after streaming {total_streamed / (1024 ** 2):.1f} MiB of {total_size / (1024 ** 3):.2f} GiB",
        flush=True,
    )
    return out_path


class _HttpRangeReader:
    def __init__(self, url: str, timeout: int = 60):
        if not url.startswith("https://"):
            raise ValueError("URL must use https://")
        self.url = url
        self.timeout = timeout
        self.total = self._probe()
        self._conn = None
        self._host_key = None

    def _probe(self) -> int:
        req = urllib.request.Request(
            self.url, headers={"User-Agent": "Yucca-TWRP/1.0", "Range": "bytes=0-0"}, method="GET"
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            if resp.status == 206:
                cr = resp.getheader("Content-Range") or ""
                m = re.fullmatch(r"bytes \d+-\d+/(\d+)", cr.strip())
                if m:
                    return int(m.group(1))
            raise ValueError(f"Server does not support HTTP Range (status={resp.status})")

    def _drop(self):
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None
            self._host_key = None

    def read_plain(self, start: int, end: int) -> tuple[bytes, int]:
        expected = end - start + 1
        parsed = urllib.parse.urlsplit(self.url)
        host_key = (parsed.scheme, parsed.hostname, parsed.port)
        target = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        for attempt in range(4):
            try:
                if self._conn is None or self._host_key != host_key:
                    self._drop()
                    self._conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, timeout=self.timeout)
                    self._host_key = host_key
                self._conn.request(
                    "GET", target,
                    headers={"User-Agent": "Yucca-TWRP/1.0", "Range": f"bytes={start}-{end}", "Connection": "keep-alive"},
                )
                resp = self._conn.getresponse()
                if resp.status in (301, 302, 303, 307, 308):
                    loc = resp.getheader("Location")
                    resp.read()
                    self._drop()
                    if not loc:
                        raise RuntimeError("Redirect without Location header")
                    self.url = urllib.parse.urljoin(self.url, loc)
                    parsed = urllib.parse.urlsplit(self.url)
                    host_key = (parsed.scheme, parsed.hostname, parsed.port)
                    target = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
                    continue
                if resp.status != 206:
                    raise RuntimeError(f"Unexpected HTTP {resp.status} for range {start}-{end}")
                buf = bytearray()
                while len(buf) < expected:
                    part = resp.read(min(1 << 20, expected - len(buf)))
                    if not part:
                        raise EOFError(f"Short read on range {start}-{end}")
                    buf.extend(part)
                if resp.will_close:
                    self._drop()
                return bytes(buf), self.total
            except (OSError, EOFError, http.client.HTTPException):
                self._drop()
                if attempt == 3:
                    raise
                time.sleep(0.5 * (attempt + 1))
        raise RuntimeError("HTTP Range retries exhausted")

    def close(self):
        self._drop()


def _latest_fus_version(model: str, region: str) -> str:
    url = (
        "https://fota-cloud-dn.ospserver.net/firmware/"
        f"{urllib.parse.quote(region, safe='')}/{urllib.parse.quote(model, safe='')}/version.xml"
    )
    req = urllib.request.Request(url, headers={"User-Agent": "Kies2.0_FUS"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        root = ET.fromstring(resp.read())
    latest = root.find("./firmware/version/latest")
    if latest is None or not (latest.text or "").strip():
        raise ValueError(f"No latest firmware found for {model}/{region}")
    parts = latest.text.strip().split("/")
    if len(parts) == 3:
        parts.append(parts[0])
    return "/".join(parts)


def _parse_fus_status(payload: bytes) -> str:
    try:
        root = ET.fromstring(payload)
    except ET.ParseError:
        return ""
    results = root.find("./FUSBody/Results")
    return (results.findtext("Status") or "").strip() if results is not None else ""


def _xml_escape(value: str) -> str:
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _sl_logic_check(value: str, nonce: str) -> str:
    return "" if len(value) < 16 else "".join(value[ord(char) & 15] for char in nonce)


def _modern_inform_xml(fw: str, model: str, region: str, nonce: str, imei: str = "") -> bytes:
    fields = [
        ("CmdID", "1", False),
        ("REQUEST_TYPE", "2", True),
        ("BINARY_SW_VERSION", fw, True),
        ("DEVICE_SN_NUMBER", "", True),
        ("BINARY_LOCAL_CODE", region, True),
        ("BINARY_MODEL_NAME", model, True),
        ("ACCESS_MODE", "1", True),
        ("BINARY_NATURE", "1", True),
        ("LOGIC_CHECK", _sl_logic_check(fw, nonce), True),
    ]
    put = "".join(
        f"<{name}>{'<Data>' + _xml_escape(value) + '</Data>' if data else _xml_escape(value)}</{name}>"
        for name, value, data in fields
    )
    put += "<CLIENT_LANGUAGE><Type>String</Type><Type>ISO 3166-1-alpha-3</Type><Data>1033</Data></CLIENT_LANGUAGE>"
    get = "<Get><CmdID>2</CmdID><BINARY_SW_VERSION/></Get>"
    if region == "EUX":
        put += "<DEVICE_CC_CODE><Data>DE</Data></DEVICE_CC_CODE><MCC_NUM><Data>262</Data></MCC_NUM><MNC_NUM><Data>01</Data></MNC_NUM>"
    elif region == "EUY":
        put += "<DEVICE_CC_CODE><Data>RS</Data></DEVICE_CC_CODE><MCC_NUM><Data>220</Data></MCC_NUM><MNC_NUM><Data>01</Data></MNC_NUM>"
    return (
        f"<FUSMsg><FUSHdr><ProtoVer>1.0</ProtoVer><SessionID>0</SessionID><MsgID>1</MsgID></FUSHdr>"
        f"<FUSBody><Put>{put}</Put>{get}</FUSBody></FUSMsg>"
    ).encode()


def _bifrost_auth_header(session, cloud: bool) -> str:
    nonce = session.enc_nonce if cloud else session.nonce
    return f'FUS nonce="{nonce}", signature="{session.auth}", nc="", type="", realm=""'


def _bifrost_cookie_headers(session) -> dict[str, str]:
    jar = getattr(session, "cj", ())
    values = {
        cookie.name: cookie.value for cookie in jar
        if cookie.name in {"JSESSIONID", "SESSION"} and cookie.value
    }
    value = ";".join(f"{name}={values[name]}" for name in ("JSESSIONID", "SESSION") if name in values)
    return {"Cookie": value, "Set-Cookie": value} if value else {}


def _bifrost_absorb_headers(session, response, sl) -> None:
    nonce = response.headers.get("NONCE") or response.headers.get("nonce")
    if nonce:
        if len(nonce) < 16:
            raise RuntimeError("FUS returned a truncated nonce")
        auth = sl._decrypt_nonce(nonce)
        session.enc_nonce, session.nonce, session.auth = nonce, nonce, auth


def _bifrost_post(session, url: str, body: str, *, cloud: bool):
    data = body.encode("utf-8") if body else b""
    headers = {
        "Authorization": _bifrost_auth_header(session, cloud),
        "User-Agent": "SMART 2.0",
        "Content-Length": str(len(data)),
        **_bifrost_cookie_headers(session),
    }
    request = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        response = session.opener.open(request, timeout=60)
    except urllib.error.HTTPError as error:
        session._absorb_response_headers(error)
        raise
    with response:
        session._absorb_response_headers(response)
        return response.read(), dict(response.headers)


def _refresh_logic_check(body: str, nonce: str) -> str:
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return body
    put = root.find("./FUSBody/Put")
    if put is None:
        return body
    logic = put.find("./LOGIC_CHECK/Data")
    if logic is None:
        return body
    modern_filename = put.findtext("./BINARY_NAME/Data")
    legacy_filename = put.findtext("./BINARY_FILE_NAME/Data")
    if modern_filename:
        value = modern_filename[-25:-9]
    elif legacy_filename:
        value = legacy_filename.split(".", 1)[0][-16:]
    else:
        value = put.findtext("./BINARY_SW_VERSION/Data") or put.findtext("./DEVICE_FW_VERSION/Data")
    if value is not None:
        logic.text = _sl_logic_check(value, nonce)
    return ET.tostring(root, encoding="unicode")


def _bifrost_make_req(session, endpoint: str, body: str, sl) -> bytes:
    if not session.enc_nonce and endpoint != sl.EP_NONCE:
        session.generate_nonce()
    url = sl.URL_BASE + endpoint
    for attempt in range(2):
        previous_nonce = session.enc_nonce
        body = _refresh_logic_check(body, session.nonce)
        try:
            payload, _ = session._post(url, body, cloud=False)
        except urllib.error.HTTPError as error:
            if endpoint == sl.EP_NONCE:
                if (
                    error.code == 401
                    and session.enc_nonce != previous_nonce
                    and session.enc_nonce
                    and session.auth
                ):
                    try:
                        return error.read()
                    finally:
                        error.close()
                error.close()
                raise
            error.close()
            if error.code != 401 or attempt:
                raise
            if not session.enc_nonce or session.enc_nonce == previous_nonce:
                session.generate_nonce()
            continue
        status = _parse_fus_status(payload)
        if status != "401":
            if endpoint == getattr(sl, "EP_INIT", None) and status not in {"", "0", "200", "S00"}:
                raise RuntimeError(f"FUS initialization returned status {status}")
            return payload
        if (
            endpoint == sl.EP_NONCE
            and session.enc_nonce != previous_nonce
            and session.enc_nonce
            and session.auth
        ):
            return payload
        if endpoint == sl.EP_NONCE:
            raise RuntimeError("FUS nonce request was rejected without a fresh signed nonce")
        if attempt:
            raise RuntimeError(f"FUS returned status 401 for {endpoint} after nonce refresh")
        if not session.enc_nonce or session.enc_nonce == previous_nonce:
            session.generate_nonce()
    raise RuntimeError(f"FUS request failed: {endpoint}")


def _bifrost_generate_nonce(session, sl) -> None:
    previous = session.enc_nonce
    _bifrost_make_req(session, sl.EP_NONCE, "", sl)
    if not session.enc_nonce or not session.auth or session.enc_nonce == previous:
        raise RuntimeError("FUS did not return a fresh signed nonce")


def _use_bifrost_auth(sl) -> None:
    """Apply Bifrost-compatible headers, cookies, XML, and nonce-refresh behavior."""
    sl.FusSession._auth_header = _bifrost_auth_header
    sl.FusSession._post = _bifrost_post
    sl.FusSession._absorb_response_headers = lambda session, response: _bifrost_absorb_headers(session, response, sl)
    sl.FusSession.generate_nonce = lambda session: _bifrost_generate_nonce(session, sl)
    sl.FusSession.makereq = lambda session, endpoint, body="": _bifrost_make_req(session, endpoint, body, sl)
    sl._build_inform_xml = _modern_inform_xml


def fetch_from_fus(model: str, region: str, out_path: Path, *, member_name: str = "recovery.img") -> Path:
    AES = _ensure_crypto_aes()
    fus_dir = Path(__file__).resolve().parent / "fus"
    if str(fus_dir) not in sys.path:
        sys.path.insert(0, str(fus_dir))
    import samloader_lite as sl

    _use_bifrost_auth(sl)
    fw = _latest_fus_version(model, region)
    print(f"Latest FUS firmware for {model}/{region}: {fw}", flush=True)
    session, info, _ = sl.perform_inform(model, region, fw=fw)
    filename = info["binary_filename"]
    total = int(info["binary_size"])
    if filename.endswith(".enc4"):
        key = sl._key_v4(info["fw_version_full"], info["logic_value"])
    elif filename.endswith(".enc2"):
        key = sl._key_v2(info["fw_version_full"], info.get("model", model), region)
    else:
        raise ValueError(f"Unexpected FUS binary name: {filename}")
    base_path = (info.get("binary_path") or info.get("model_path") or "").rstrip("/")
    full_path = f"{base_path}/{filename}"
    init_xml = sl._build_init_xml(
        filename, info["fw_version_full"], info.get("model_type", ""), region, session.nonce or ""
    ).decode()
    session.makereq(sl.EP_INIT, init_xml)

    cloud_parsed = urllib.parse.urlsplit(sl.URL_CLOUD)
    cloud_host = cloud_parsed.hostname
    cloud_port = cloud_parsed.port or 443
    cloud_path = cloud_parsed.path or "/"
    cloud_conn = {"conn": None}

    def drop_conn() -> None:
        if cloud_conn["conn"] is not None:
            try:
                cloud_conn["conn"].close()
            except Exception:
                pass
            cloud_conn["conn"] = None

    def refresh_session() -> None:
        nonlocal session, info
        drop_conn()
        session, info, _ = sl.perform_inform(model, region, fw=fw)
        fresh_init = sl._build_init_xml(
            info["binary_filename"], info["fw_version_full"], info.get("model_type", ""), region, session.nonce or ""
        ).decode()
        session.makereq(sl.EP_INIT, fresh_init)

    def read_plain(start: int, end: int) -> tuple[bytes, int]:
        aligned_start = start & ~15
        aligned_end = min(total - 1, ((end + 1 + 15) & ~15) - 1)
        is_last = aligned_end == total - 1
        # Samsung FUS cloud rejects percent-encoded slashes (%2F) with HTTP 404.
        target_uri = f"{cloud_path}?file={full_path}"
        expected_len = aligned_end - aligned_start + 1
        for attempt in range(4):
            headers = {
                "Authorization": session._auth_header(cloud=True),
                "User-Agent": sl.USER_AGENT,
                "Range": f"bytes={aligned_start}-{aligned_end}",
                "Connection": "keep-alive",
            }
            if getattr(session, "cookie", None):
                headers["Cookie"] = session.cookie
            try:
                if cloud_conn["conn"] is None:
                    cloud_conn["conn"] = http.client.HTTPSConnection(cloud_host, cloud_port, timeout=60)
                cloud_conn["conn"].request("GET", target_uri, headers=headers)
                resp = cloud_conn["conn"].getresponse()
                if resp.status != 206:
                    code = resp.status
                    resp.read()
                    drop_conn()
                    if attempt == 3 or code not in {400, 401, 403, 408, 429, 500, 502, 503, 504}:
                        raise RuntimeError(f"FUS returned HTTP {code} for range {aligned_start}-{aligned_end}")
                    time.sleep(0.5 * (attempt + 1))
                    refresh_session()
                    continue
                raw = resp.read()
                if resp.will_close:
                    drop_conn()
                if len(raw) != expected_len:
                    drop_conn()
                    raise EOFError(f"Short FUS read: got {len(raw)}, expected {expected_len}")
                plain = AES.new(key, AES.MODE_ECB).decrypt(raw)
                if is_last and plain:
                    pad = plain[-1]
                    if 1 <= pad <= 16 and plain[-pad:] == bytes([pad]) * pad:
                        plain = plain[:-pad]
                lead = start - aligned_start
                want = min(end - start + 1, max(0, len(plain) - lead))
                return plain[lead:lead + want], (aligned_start + len(plain) if is_last else total)
            except (OSError, EOFError, urllib.error.URLError, http.client.HTTPException, RuntimeError):
                drop_conn()
                if attempt == 3:
                    raise
                time.sleep(0.5 * (attempt + 1))
                refresh_session()
        raise RuntimeError("FUS Range retries exhausted")

    try:
        return extract_recovery_from_zip_stream(read_plain, total, out_path, member_name=member_name)
    finally:
        drop_conn()


def fetch_from_url(url: str, out_path: Path) -> Path:
    if not url.startswith("https://"):
        raise ValueError("URL must use https://")
    clean_name = Path(urllib.parse.urlsplit(url).path).name.lower()
    if clean_name.endswith(".zip"):
        reader = _HttpRangeReader(url)
        try:
            return extract_recovery_from_zip_stream(reader.read_plain, reader.total, out_path)
        finally:
            reader.close()

    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="url-rec-") as tmp:
        dl = Path(tmp) / (clean_name or "download")
        subprocess.run(["curl", "-fL", "--retry", "3", "-o", str(dl), url], check=True)
        with dl.open("rb") as fh:
            head = fh.read(8)
        if head == b"ANDROID!":
            shutil.copyfile(dl, out_path)
        elif zipfile.is_zipfile(dl):
            payload = dl.read_bytes()
            return extract_recovery_from_zip_stream(
                lambda s, e: (payload[s:e + 1], len(payload)), len(payload), out_path
            )
        elif clean_name.endswith(".lz4"):
            _decompress_lz4(dl, out_path)
        else:
            from refresh_prebuilt import extract_stock_recovery
            rec = extract_stock_recovery(dl, Path(tmp) / "ex")
            shutil.copyfile(rec, out_path)
    _validate_recovery_magic(out_path)
    return out_path


def main():
    p = argparse.ArgumentParser(description=__doc__)
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--url", help="Direct HTTPS URL to firmware ZIP, AP_*.tar[.md5], or recovery.img[.lz4]")
    src.add_argument("--model", help="Samsung model (e.g. SM-S9260) for official FUS streaming")
    p.add_argument("--region", default="CHC", help="CSC region for FUS (default: CHC)")
    p.add_argument("--out", type=Path, required=True, help="Output raw recovery.img path")
    args = p.parse_args()

    if args.url:
        out = fetch_from_url(args.url, args.out)
    else:
        out = fetch_from_fus(args.model, args.region, args.out)
    print(f"Ready: {out}")


if __name__ == "__main__":
    main()
