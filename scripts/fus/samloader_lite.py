#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""samloader_lite.py — 自包含的 Samsung FUS (Bifrost / NF_SmartDownload*) 客户端.

基于 SamloaderKotlin (zacharee/SamloaderKotlin, MIT) 的现代协议实现:
  * 端点: NF_SmartDownloadGenerateNonce / NF_SmartDownloadBinaryInform /
          NF_SmartDownloadBinaryInitForMass / cloud-neofussvr.samsungmobile.com
  * User-Agent: "SMART 2.0"
  * NONCE: 服务端返回 16 字符明文; 通过 authenticateBlock(nonce, auth_param.dat)
    生成 32 字节十六进制签名 (auth)
  * LOGIC_CHECK 直接用 raw 16 字符 NONCE 作为索引器
  * imeiSerial 留空 ("") — Samsung 官方协议允许

依赖二进制资源: data/auth_param.dat (820792 B, magic=SEAW), 来自 SamloaderKotlin
moko-resources, MIT 许可, 已在仓库内 vendor.

CLI:
  check    --model SM-S9180 --region TGY
  download --model SM-S9180 --region TGY --out-dir /tmp/fw
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.cookiejar as _cookiejar
import os
import re
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Optional, Tuple

from Crypto.Cipher import AES

# ---- 常量 ----------------------------------------------------------------
URL_BASE  = 'https://neofussvr.sslcs.cdngc.net/'
EP_NONCE  = 'NF_SmartDownloadGenerateNonce.do'
EP_INFORM = 'NF_SmartDownloadBinaryInform.do'
EP_INIT   = 'NF_SmartDownloadBinaryInitForMass.do'
URL_CLOUD = 'http://cloud-neofussvr.samsungmobile.com/NF_SmartDownloadBinaryForMass.do'
USER_AGENT = 'SMART 2.0'

URL_VERSION = 'https://fota-cloud-dn.ospserver.net/firmware/{region}/{model}/version.xml'

AUTH_PARAM_PATH = Path(__file__).resolve().parent / 'data' / 'auth_param.dat'

SHIFT_INDICES = (0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11)


# ---- authenticateBlock (Bifrost) -----------------------------------------

_AUTH_PARAM_CACHE: Optional[bytes] = None


def _load_auth_param() -> bytes:
    global _AUTH_PARAM_CACHE
    if _AUTH_PARAM_CACHE is None:
        if not AUTH_PARAM_PATH.exists():
            raise FileNotFoundError(
                f'缺少 auth_param.dat: {AUTH_PARAM_PATH}\n'
                f'请从 SamloaderKotlin moko-resources/files/ 复制此文件.')
        data = AUTH_PARAM_PATH.read_bytes()
        if data[:4] != b'SEAW':
            raise ValueError(f'auth_param.dat magic 非 SEAW: {data[:4]!r}')
        _AUTH_PARAM_CACHE = data
    return _AUTH_PARAM_CACHE


def _parse_auth_header(buf: bytes) -> dict:
    vals = [int.from_bytes(buf[i*4:i*4+4], 'little') for i in range(14)]
    return {
        'magic':     vals[0],
        'alignment': vals[1],
        'b1_off':    vals[2],  'b1_size': vals[3],
        'b2_off':    vals[4],  'b2_size': vals[5],
        'b5_off':    vals[6],  'b5_size': vals[7],
        'b6_off':    vals[8],  'b6_size': vals[9],
        'b3_off':    vals[10], 'b3_size': vals[11],
        'b4_off':    vals[12], 'b4_size': vals[13],
    }


def _authenticate_block(in_block: bytes, auth_param: bytes) -> bytes:
    """直接从 SamloaderKotlin CryptUtils.kt 端口的 9-round 块密码."""
    HDR = 56
    h = _parse_auth_header(auth_param[:HDR])
    base_final = h['b1_size']
    final_src_start = 288  # 9 * 32

    def s(pos: int, n: int) -> bytes:
        # body lookup, pos is relative to header end
        start = HDR + pos
        return auth_param[start:start + n]

    temp = bytearray(320)
    for i in range(16):
        temp[i] = in_block[i] & 0xFF
    out = bytearray(16)
    v15 = bytearray(64)

    for j in range(9):
        src_start = j * 32
        next_src_start = (j + 1) * 32
        blk_id_base = j * 16
        src_mid = src_start + 16

        for idx in range(16):
            temp[src_start + 16 + idx] = temp[src_start + SHIFT_INDICES[idx]]

        for i in range(4):
            i4 = i << 2
            i16 = i << 4
            blk_id_row = blk_id_base + i4
            base262 = (base_final + h['b2_size'] + h['b3_size']
                       + (6144 * (i + (j << 2))))

            for k in range(4):
                idx_val = temp[src_mid + i4 + k]
                blk_id = blk_id_row + k
                base257 = (blk_id << 12) + (idx_val << 4)
                sel_offset = base_final + h['b2_size'] + (blk_id << 5)
                src16 = s(base257, 16)
                selector = s(sel_offset, 32)
                out_start = i16 + (k << 2)

                for out_idx in range(4):
                    acc = 0
                    sel_base = out_idx << 3
                    for bit_idx in range(8):
                        sel_byte = selector[sel_base + bit_idx]
                        src_idx = (sel_byte >> 3) & 0x1F
                        bit_pos = 7 - (sel_byte & 7)
                        src_byte = src16[src_idx] if src_idx < 16 else 0
                        acc |= ((src_byte >> bit_pos) & 1) << (7 - bit_idx)
                    v15[out_start + out_idx] = acc & 0xFF

            for k2 in range(4):
                a1 = v15[i16 + k2]
                a2 = v15[i16 + k2 + 4]
                a3 = v15[i16 + k2 + 8]
                a4 = v15[i16 + k2 + 12]
                tbl = s(base262 + 1536 * k2, 1536)
                hi1 = ((a1 & 0xF0) | (a2 >> 4)) & 0xFF
                lo1 = (((a1 & 0x0F) << 4) | (a2 & 0x0F)) & 0xFF
                v6 = ((16 * tbl[hi1]) ^ tbl[256 + lo1]) & 0xFF
                hi2 = ((a3 & 0xF0) | (a4 >> 4)) & 0xFF
                lo2 = (((a3 & 0x0F) << 4) | (a4 & 0x0F)) & 0xFF
                v7 = ((16 * tbl[512 + hi2]) ^ tbl[768 + lo2]) & 0xFF
                hi3 = ((v6 & 0xF0) | (v7 >> 4)) & 0xFF
                lo3 = (((v6 & 0x0F) << 4) | (v7 & 0x0F)) & 0xFF
                temp[next_src_start + i4 + k2] = (
                    (16 * tbl[1024 + hi3]) ^ tbl[1280 + lo3]) & 0xFF

    for idx in range(16):
        pos = base_final + (idx << 8) + temp[SHIFT_INDICES[idx] + final_src_start]
        out[idx] = auth_param[HDR + pos]

    return bytes(out)


def _decrypt_nonce(enc_nonce: str) -> str:
    """SamloaderKotlin: take(16).padEnd(0...) → authenticateBlock → hex."""
    s = enc_nonce[:16]
    if len(s) < 16:
        s = s + '0' * (16 - len(s))
    return _authenticate_block(s.encode('utf-8'),
                                _load_auth_param()).hex()


def _logic_check(input_str: str, nonce: str) -> str:
    """LOGIC_CHECK = nonce 中每个字符 c → input[ord(c)&0xf]."""
    if len(input_str) < 16:
        return ''
    return ''.join(input_str[ord(c) & 0xF] for c in nonce)


# ---- AES file decrypt (.enc4 / .enc2 unchanged from old protocol) --------

def _key_v4(fw_version: str, logic_value: str) -> bytes:
    key_str = _logic_check(fw_version, logic_value)
    return hashlib.md5(key_str.encode('utf-8')).digest()


def _key_v2(fw_version: str, model: str, region: str) -> bytes:
    return hashlib.md5(f'{region}:{model}:{fw_version}'.encode('utf-8')).digest()


def _unpad(b: bytes) -> bytes:
    return b[:-b[-1]] if b else b


def _decrypt_file_ecb(src: Path, dst: Path, key: bytes) -> None:
    cipher = AES.new(key, AES.MODE_ECB)
    BS = 4096 * 16
    size = src.stat().st_size
    written = 0
    with src.open('rb') as fi, dst.open('wb') as fo:
        while True:
            chunk = fi.read(BS)
            if not chunk:
                break
            written += len(chunk)
            plain = cipher.decrypt(chunk)
            if written >= size:  # last chunk → strip PKCS7
                plain = _unpad(plain)
            fo.write(plain)


# ---- Latest version ------------------------------------------------------

def _normalize_vercode(v: str) -> str:
    """`PDA/CSC/CP` 或 `PDA/CSC/CP/PDA` → 4 段统一."""
    parts = v.split('/')
    if len(parts) == 3:
        parts.append(parts[0])
    return '/'.join(parts)


def _fetch_latest_version(model: str, region: str) -> str:
    url = URL_VERSION.format(region=region, model=model)
    req = urllib.request.Request(url, headers={'User-Agent': USER_AGENT})
    with urllib.request.urlopen(req, timeout=30) as r:
        body = r.read().decode('utf-8', 'replace')
    root = ET.fromstring(body)
    latest = root.find('./firmware/version/latest')
    if latest is None or not (latest.text or '').strip():
        raise RuntimeError(f'未在 version.xml 中找到 latest: {url}')
    return _normalize_vercode(latest.text.strip())


# ---- FUS session ---------------------------------------------------------

class FusSession:
    def __init__(self) -> None:
        self.cj = _cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cj))
        self.enc_nonce: str = ''
        self.nonce: str = ''     # 与 enc_nonce 等价 (新协议)
        self.auth: str = ''
        self.session_id: str = ''

    def _auth_header(self, cloud: bool) -> str:
        nonce_part = self.enc_nonce if cloud else ''
        return (f'FUS nonce="{nonce_part}", signature="{self.auth}", '
                f'nc="", type="", realm=""')

    def _absorb_response_headers(self, resp) -> None:
        n = resp.headers.get('NONCE') or resp.headers.get('nonce')
        if n:
            self.enc_nonce = n
            self.nonce = n
            try:
                self.auth = _decrypt_nonce(n)
            except Exception as e:  # noqa: BLE001
                print(f'[!] decrypt_nonce 失败: {e}', file=sys.stderr)
        # JSESSIONID
        sc = resp.headers.get_all('Set-Cookie') or []
        for line in sc:
            m = re.search(r'JSESSIONID=([^;]+)', line)
            if m:
                self.session_id = m.group(1)
                break

    def _post(self, url: str, body: str, *, cloud: bool) -> Tuple[bytes, dict]:
        data = body.encode('utf-8') if body else b''
        headers = {
            'Authorization': self._auth_header(cloud=cloud),
            'User-Agent': USER_AGENT,
            'Cookie': f'JSESSIONID={self.session_id}',
            'Content-Length': str(len(data)),
        }
        req = urllib.request.Request(url, data=data, headers=headers,
                                     method='POST')
        try:
            resp = self.opener.open(req, timeout=60)
        except urllib.error.HTTPError as e:
            self._absorb_response_headers(e)
            raise
        self._absorb_response_headers(resp)
        return resp.read(), dict(resp.headers)

    def generate_nonce(self) -> None:
        self._post(URL_BASE + EP_NONCE, '', cloud=False)
        if not self.enc_nonce:
            raise RuntimeError('GenerateNonce 未返回 NONCE 头')

    def makereq(self, ep: str, body: str) -> bytes:
        if not self.enc_nonce and ep != EP_NONCE:
            self.generate_nonce()
        try:
            data, _ = self._post(URL_BASE + ep, body, cloud=False)
            return data
        except urllib.error.HTTPError as e:
            if e.code == 401:
                # 401 → 重生 nonce 再试一次 (Bifrost 行为)
                self.generate_nonce()
                data, _ = self._post(URL_BASE + ep, body, cloud=False)
                return data
            raise

    def download_stream(self, file_path: str, *, start: int = 0):
        url = f'{URL_CLOUD}?file={file_path}'
        headers = {
            'Authorization': self._auth_header(cloud=True),
            'User-Agent': USER_AGENT,
        }
        if start > 0:
            headers['Range'] = f'bytes={start}-'
        req = urllib.request.Request(url, headers=headers, method='GET')
        return self.opener.open(req, timeout=600)


# ---- XML builders --------------------------------------------------------

def _xml_escape(s: str) -> str:
    return (s.replace('&', '&amp;').replace('<', '&lt;')
             .replace('>', '&gt;').replace('"', '&quot;'))


def _data_node(tag: str, text: str) -> str:
    return f'<{tag}><Data>{_xml_escape(text)}</Data></{tag}>'


def _build_inform_xml(fw: str, model: str, region: str, nonce: str,
                      imei: str = '') -> bytes:
    logic = _logic_check(fw, nonce).strip()
    extra = ''
    if region == 'EUX':
        extra = (_data_node('DEVICE_CC_CODE', 'DE')
                 + _data_node('MCC_NUM', '262')
                 + _data_node('MNC_NUM', '01'))
    elif region == 'EUY':
        extra = (_data_node('DEVICE_CC_CODE', 'RS')
                 + _data_node('MCC_NUM', '220')
                 + _data_node('MNC_NUM', '01'))

    xml = (
        '<FUSMsg>'
          '<FUSHdr>'
            '<ProtoVer>1</ProtoVer>'
            '<SessionID>0</SessionID>'
            '<MsgID>1</MsgID>'
          '</FUSHdr>'
          '<FUSBody>'
            '<Put>'
              '<CmdID>1</CmdID>'
              + _data_node('ACCESS_MODE', '1')
              + _data_node('BINARY_NATURE', '1')
              + _data_node('REQUEST_TYPE', '2')
              + _data_node('LOGIC_CHECK', logic)
              + _data_node('BINARY_SW_VERSION', fw)
              + _data_node('DEVICE_SN_NUMBER', imei)
              + _data_node('BINARY_LOCAL_CODE', region)
              + _data_node('BINARY_MODEL_NAME', model) +
              '<CLIENT_LANGUAGE>'
                '<Type>String</Type>'
                '<Type>ISO 3166-1-alpha-3</Type>'
                '<Data>1033</Data>'
              '</CLIENT_LANGUAGE>'
              + extra +
            '</Put>'
            '<Get>'
              '<CmdID>2</CmdID>'
              '<BINARY_SW_VERSION/>'
            '</Get>'
          '</FUSBody>'
        '</FUSMsg>'
    )
    return xml.encode('utf-8')


def _build_init_xml(filename: str, fw: str, model_type: str,
                    region: str, nonce: str) -> bytes:
    special = filename[len(filename) - 25:len(filename) - 9]
    logic = _logic_check(special, nonce)
    xml = (
        '<FUSMsg>'
          '<FUSHdr>'
            '<ProtoVer>1</ProtoVer>'
            '<SessionID>0</SessionID>'
            '<MsgID>1</MsgID>'
          '</FUSHdr>'
          '<FUSBody>'
            '<Put>'
              + _data_node('BINARY_NAME', filename)
              + _data_node('BINARY_SW_VERSION', fw)
              + _data_node('DEVICE_LOCAL_CODE', region)
              + _data_node('DEVICE_MODEL_TYPE', model_type)
              + _data_node('LOGIC_CHECK', logic) +
            '</Put>'
          '</FUSBody>'
        '</FUSMsg>'
    )
    return xml.encode('utf-8')


# ---- Inform parser -------------------------------------------------------

def _data_text(parent: ET.Element, tag: str) -> Optional[str]:
    el = parent.find(tag)
    if el is None:
        return None
    d = el.find('Data')
    if d is None:
        return (el.text or '').strip() or None
    return (d.text or '').strip() or None


def _parse_inform(xml_bytes: bytes) -> dict:
    root = ET.fromstring(xml_bytes)
    body = root.find('FUSBody')
    if body is None:
        raise RuntimeError('BinaryInform: 缺 FUSBody')
    results = body.find('Results')
    status = (results.findtext('Status') or '').strip() if results is not None else ''
    put = body.find('Put')

    if status == '408' or put is None:
        raise RuntimeError(f'BinaryInform Status={status} (设备/区域无效或被拒)')
    if status and status not in ('200', '0'):
        # 若 put 存在仍尝试解析
        pass

    fname = _data_text(put, 'BINARY_NAME')
    bsize = _data_text(put, 'BINARY_BYTE_SIZE')
    bpath = _data_text(put, 'MODEL_PATH')
    fwver = _data_text(put, 'BINARY_SW_VERSION')
    mtype = _data_text(put, 'DEVICE_MODEL_TYPE')

    # logic_value: LOGIC_VALUE_FACTORY / LOGIC_VALUE_HOME — 这里 element 内含 <Data>
    lv_el = put.find('LOGIC_VALUE_FACTORY')
    if lv_el is None:
        lv_el = put.find('LOGIC_VALUE_HOME')
    logic_value = None
    if lv_el is not None:
        d = lv_el.find('Data')
        logic_value = (d.text if d is not None else lv_el.text or '').strip() or None

    if not (fname and bsize and bpath and fwver):
        raise RuntimeError(f'BinaryInform 缺关键字段: '
                           f'name={fname} size={bsize} path={bpath} fw={fwver}')

    pda, csc, modem, build = (fwver.split('/') + ['', '', '', ''])[:4]
    return {
        'binary_filename':   fname,
        'binary_size':       int(bsize),
        'binary_path':       bpath,
        'fw_version_full':   fwver,
        'pda':               pda,
        'csc':               csc,
        'modem':             modem,
        'build':             build or pda,
        'model_type':        mtype or '',
        'logic_value':       logic_value or '',
    }


# ---- High-level API ------------------------------------------------------

def perform_inform(model: str, region: str, *,
                   user_imei: str = '',
                   fw: Optional[str] = None
                   ) -> Tuple[FusSession, dict, str]:
    fw = fw or _fetch_latest_version(model, region)
    sess = FusSession()
    sess.generate_nonce()
    xml = _build_inform_xml(fw, model, region, sess.nonce, imei=user_imei)
    raw = sess.makereq(EP_INFORM, xml.decode('utf-8'))
    info = _parse_inform(raw)
    info.setdefault('model', model)
    return sess, info, user_imei


# ---- CLI -----------------------------------------------------------------

def _cmd_check(args: argparse.Namespace) -> int:
    sess, info, _ = perform_inform(args.model, args.region,
                                   user_imei=args.imei or '')
    print(f'model       : {args.model}')
    print(f'region      : {args.region}')
    print(f'fw_full     : {info["fw_version_full"]}')
    print(f'pda         : {info["pda"]}')
    print(f'csc         : {info["csc"]}')
    print(f'modem       : {info["modem"]}')
    print(f'build       : {info["build"]}')
    print(f'binary_name : {info["binary_filename"]}')
    print(f'binary_size : {info["binary_size"]:,}')
    print(f'binary_path : {info["binary_path"]}')
    return 0


def _cmd_download(args: argparse.Namespace) -> int:
    sess, info, _ = perform_inform(args.model, args.region,
                                   user_imei=args.imei or '')
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    fname = info['binary_filename']
    init_xml = _build_init_xml(fname, info['fw_version_full'],
                               info.get('model_type', ''), args.region,
                               sess.nonce or '').decode()
    sess.makereq(EP_INIT, init_xml)
    full_path = info['binary_path'].rstrip('/') + '/' + fname
    enc_path = out_dir / fname
    print(f'[*] 下载 {fname} → {enc_path}', file=sys.stderr)
    resp = sess.download_stream(full_path)
    BUF = 1 << 20
    written = 0
    with enc_path.open('wb') as f:
        while True:
            chunk = resp.read(BUF)
            if not chunk:
                break
            f.write(chunk)
            written += len(chunk)
    print(f'[i] 写入 {written:,} B', file=sys.stderr)
    if fname.endswith('.enc4'):
        key = _key_v4(info['fw_version_full'], info['logic_value'])
        plain = out_dir / fname[:-5]
        _decrypt_file_ecb(enc_path, plain, key)
        enc_path.unlink()
        print(str(plain))
    elif fname.endswith('.enc2'):
        key = _key_v2(info['fw_version_full'], args.model, args.region)
        plain = out_dir / fname[:-5]
        _decrypt_file_ecb(enc_path, plain, key)
        enc_path.unlink()
        print(str(plain))
    else:
        print(str(enc_path))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description='Samsung FUS lite client (NF_SmartDownload).')
    sub = p.add_subparsers(dest='cmd', required=True)
    pc = sub.add_parser('check')
    pc.add_argument('--model', required=True)
    pc.add_argument('--region', required=True)
    pc.add_argument('--imei', default='')
    pc.set_defaults(func=_cmd_check)
    pd = sub.add_parser('download')
    pd.add_argument('--model', required=True)
    pd.add_argument('--region', required=True)
    pd.add_argument('--imei', default='')
    pd.add_argument('--out-dir', required=True)
    pd.set_defaults(func=_cmd_download)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == '__main__':
    sys.exit(main())
