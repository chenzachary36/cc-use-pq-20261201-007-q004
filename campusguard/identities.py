"""非对称签名身份（Ed25519，RFC 8032），只依赖 Python 标准库。

转换后两类权力由不同的密钥材料承载：

* 控制端持有一把 Ed25519 私钥，用于签发策略和收录凭证；
* 每台网关持有自己的一把 Ed25519 私钥，仅用于报送观测与回执。

网关侧只保存控制端公钥，控制端侧只保存各网关公钥，任一侧的报送密钥
泄露都不能产生被对端信任的控制端签发凭据，反之亦然。
"""
from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from . import codec as c

# Ed25519 曲线参数（RFC 8032 第 5.1 节）
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _recover_x(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if (x * x - xx) % _P != 0:
        raise ValueError("曲线点不存在")
    return x if x % 2 == 0 else _P - x


# 扩展扭坐标（X, Y, Z, T），基点 B（y=4/5 mod p）
_BASE_Y = (9 - 1) * pow(9 + 1, _P - 2, _P) % _P
_BX = _recover_x(_BASE_Y)
_B = (_BX, _BASE_Y, 1, _BX * _BASE_Y % _P)
_IDENTITY = (0, 1, 1, 0)


def _point_add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    aa = (y1 - x1) * (y2 - x2) % _P
    bb = (y1 + x1) * (y2 + x2) % _P
    cc = 2 * t1 * t2 * _D % _P
    dd = 2 * z1 * z2 % _P
    ee = bb - aa
    ff = dd - cc
    gg = dd + cc
    hh = bb + aa
    return (ee * ff % _P, hh * gg % _P, ff * gg % _P, ee * hh % _P)


def _scalar_mul(point: tuple, scalar: int) -> tuple:
    result = _IDENTITY
    addend = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _base_mul(scalar: int) -> tuple:
    return _scalar_mul(_B, scalar % _L)


def _encode_point(point: tuple) -> bytes:
    x, y, z, _t = point
    zi = pow(z, _P - 2, _P)
    x = x * zi % _P
    y = y * zi % _P
    encoded = y.to_bytes(32, "little")
    if x & 1:
        encoded = (int.from_bytes(encoded, "little") | (1 << 255)).to_bytes(32, "little")
    return encoded


def _is_identity(point: tuple) -> bool:
    # 射影坐标下不能直接比较元组，仿射化后 x=0、y=1
    _x, y, z, _t = point
    return (y - z) % _P == 0


def _decode_point(encoded: bytes) -> tuple:
    if len(encoded) != 32:
        raise ValueError("点编码长度不符")
    value = int.from_bytes(encoded, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    x = _recover_x(y)
    if x & 1 != sign:
        x = _P - x
    point = (x, y, 1, x * y % _P)
    if not _is_identity(_scalar_mul(point, _L)):
        raise ValueError("点不在低阶子群内")
    return point


def _secret_to_public(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("种子长度须为 32 字节")
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return _encode_point(_base_mul(scalar % _L))


def sign(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("种子长度须为 32 字节")
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    prefix = digest[32:]
    public = _encode_point(_base_mul(scalar % _L))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_point = _encode_point(_base_mul(r))
    k = int.from_bytes(hashlib.sha512(r_point + public + message).digest(), "little") % _L
    s = (r + k * scalar) % _L
    return r_point + s.to_bytes(32, "little")


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    try:
        r_point = _decode_point(signature[:32])
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % _L
    rebuilt = _point_add(r_point, _scalar_mul(_decode_point(public), k))
    return _encode_point(_base_mul(s)) == _encode_point(rebuilt)


SEED_SIZE = 32
PUBLIC_SIZE = 32
_CONTROLLER_PREFIX = "campusguard:controller-signer:v2:"
_REPORT_PREFIX = "campusguard:gateway-report:v2:"
_SECRET_MAGIC = b"CAMPUSGUARD-ED25519-SECRET-V1\n"
_PUBLIC_MAGIC = b"CAMPUSGUARD-ED25519-PUBLIC-V1\n"


def key_fingerprint(public: bytes) -> str:
    if len(public) != PUBLIC_SIZE:
        raise ValueError("公钥长度不符")
    return hashlib.sha256(b"campusguard:identity-fingerprint:" + public).hexdigest()


@dataclass(frozen=True)
class Signer:
    """持有私钥的签名身份。"""

    seed: bytes
    public: bytes

    @classmethod
    def generate(cls) -> "Signer":
        return cls.from_seed(os.urandom(SEED_SIZE))

    @classmethod
    def from_seed(cls, seed: bytes) -> "Signer":
        return cls(seed, _secret_to_public(seed))

    def sign(self, message: bytes) -> bytes:
        return sign(self.seed, message)

    @property
    def fingerprint(self) -> str:
        return key_fingerprint(self.public)


def controller_key_id(public: bytes) -> str:
    return hashlib.sha256(_CONTROLLER_PREFIX.encode() + public).hexdigest()


def report_key_id(public: bytes, gateway: str) -> str:
    c.identifier(gateway)
    return hashlib.sha256((_REPORT_PREFIX + gateway + ":").encode() + public).hexdigest()


def _check_private_mode(metadata: os.stat_result, path: Path) -> None:
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077:
        raise c.Rejected("key_permissions", "签名私钥需要保存在仅所有者可读写的普通文件")


def _check_public_mode(metadata: os.stat_result) -> None:
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o022:
        raise c.Rejected("key_permissions", "身份公钥文件须为普通文件且不可被组或其他用户改写")


def write_signer(path: Path, signer: Signer) -> None:
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
        out.write(_SECRET_MAGIC)
        out.write(signer.seed)
        out.flush()
        os.fsync(out.fileno())


def read_signer(path: Path) -> Signer:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        metadata = os.fstat(source.fileno())
        _check_private_mode(metadata, path)
        raw = source.read(len(_SECRET_MAGIC) + SEED_SIZE + 1)
    if not raw.startswith(_SECRET_MAGIC) or len(raw) != len(_SECRET_MAGIC) + SEED_SIZE:
        raise c.Rejected("key_format", "不是受支持的 Ed25519 私钥文件")
    return Signer.from_seed(raw[len(_SECRET_MAGIC):])


def write_public(path: Path, public: bytes) -> None:
    if len(public) != PUBLIC_SIZE:
        raise ValueError("公钥长度不符")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(descriptor, "wb") as out:
            out.write(_PUBLIC_MAGIC)
            out.write(public.hex().encode("ascii"))
            out.write(b"\n")
            out.flush()
            os.fsync(out.fileno())
    finally:
        os.chmod(path, 0o644)


def read_public(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        metadata = os.fstat(source.fileno())
        _check_public_mode(metadata)
        raw = source.read(4096)
    lines = raw.splitlines()
    if len(lines) != 2 or lines[0] != _PUBLIC_MAGIC.rstrip(b"\n"):
        raise c.Rejected("key_format", "不是受支持的 Ed25519 公钥文件")
    try:
        public = bytes.fromhex(lines[1].decode("ascii"))
    except ValueError:
        raise c.Rejected("key_format", "公钥编码不是十六进制") from None
    if len(public) != PUBLIC_SIZE:
        raise c.Rejected("key_format", "公钥长度不符")
    return public
