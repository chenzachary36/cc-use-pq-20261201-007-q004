from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import stat
from pathlib import Path

from . import codec as c
from . import identities as idn

FORMAT = 1
FORMAT_V2 = 2
KEY_SIZE = 32
ROLES = {"controller", "gateway"}
CONTROLLER_SIGNER = "controller"
SIGNATURE_SIZE = 64


def make_key(path: Path) -> None:
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
        out.write(secrets.token_bytes(KEY_SIZE))
        out.flush()
        os.fsync(out.fileno())


def read_key(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077:
            raise c.Rejected("key_permissions", "密钥需要保存在仅所有者可读写的普通文件")
        value = source.read(KEY_SIZE + 1)
    if len(value) != KEY_SIZE:
        raise c.Rejected("key_length", "密钥长度不符")
    return value


def key_id(key: bytes, gateway: str) -> str:
    c.identifier(gateway)
    return hmac.new(key, ("campusguard:gateway:" + gateway).encode(), hashlib.sha256).hexdigest()


def key_scope(key: bytes) -> str:
    return hmac.new(key, b"campusguard:exclusive-key", hashlib.sha256).hexdigest()


def compute_tag(payload: dict, role: str, key: bytes) -> str:
    if role not in ROLES:
        raise ValueError("无法识别通讯方向")
    material = f"campusguard:v{FORMAT}:{role}".encode() + b"\0" + c.canonical(payload)
    return hmac.new(key, material, hashlib.sha256).hexdigest()


def send(payload: dict, role: str, key: bytes) -> dict:
    return {"format": FORMAT, "payload": payload, "tag": compute_tag(payload, role, key)}


def receive(message: object, role: str, key: bytes) -> dict:
    def object_payload(value):
        if type(value) is not dict:
            raise c.bad("报文需要对象正文")
        return value

    envelope = c.object_of(
        message,
        {"format": c.integer(FORMAT, FORMAT), "payload": object_payload, "tag": c.hexdigest},
    )
    required = compute_tag(envelope["payload"], role, key)
    if not hmac.compare_digest(envelope["tag"], required):
        raise c.Rejected("bad_signature", "无法核验报文的签名")
    return envelope["payload"]


def bounded_batch(messages: object, *, limit: int = 100) -> list[dict]:
    if type(messages) is not list or not 1 <= len(messages) <= limit:
        raise c.bad(f"每次上传须包含 1 至 {limit} 份报文")
    if any(type(message) is not dict for message in messages):
        raise c.bad("报文须为对象")
    return messages


def signing_material(role: str, payload: dict) -> bytes:
    if role not in ROLES:
        raise ValueError("无法识别通讯方向")
    return f"campusguard:v{FORMAT_V2}:{role}".encode() + b"\0" + c.canonical(payload)


def send_v2(payload: dict, role: str, signer: idn.Signer, signer_id: str) -> dict:
    """用 Ed25519 私钥签发 v2 信封，绑定签名身份指纹与通讯方向。"""
    c.hexdigest(signer_id)
    signature = signer.sign(signing_material(role, payload)).hex()
    return {"format": FORMAT_V2, "payload": payload, "signer": signer_id, "signature": signature}


def verify_v2(message: object, role: str, public: bytes, expected_id: str) -> dict:
    """核验 v2 信封的签名方向、签名身份与正文。"""
    envelope = c.object_of(
        message,
        {
            "format": c.integer(FORMAT_V2, FORMAT_V2),
            "payload": lambda value: value if type(value) is dict else c.bad("报文需要对象正文"),
            "signer": c.hexdigest,
            "signature": c.text(SIGNATURE_SIZE * 2),
        },
    )
    if not hmac.compare_digest(envelope["signer"], expected_id):
        raise c.Rejected("unknown_signer", "报文签名身份不在本地信任范围内")
    try:
        signature = bytes.fromhex(envelope["signature"])
    except ValueError:
        raise c.Rejected("bad_signature", "签名编码无效") from None
    if len(signature) != SIGNATURE_SIZE or not idn.verify(
        public, signing_material(role, envelope["payload"]), signature
    ):
        raise c.Rejected("bad_signature", "无法核验报文的签名")
    return envelope["payload"]


def envelope_format(message: object) -> int:
    """识别信封版本，未知结构一律拒绝。"""
    if type(message) is not dict:
        raise c.bad("报文需要对象正文")
    version = message.get("format")
    if type(version) is not int or version not in (FORMAT, FORMAT_V2):
        raise c.Rejected("unknown_format", "报文格式不在支持范围")
    if version == FORMAT and set(message) != {"format", "payload", "tag"}:
        raise c.bad("v1 报文包含未定义字段")
    if version == FORMAT_V2 and set(message) != {"format", "payload", "signer", "signature"}:
        raise c.bad("v2 报文包含未定义字段")
    return version
