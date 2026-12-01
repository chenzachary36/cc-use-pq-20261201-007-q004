from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path
from typing import Callable

from . import codec as c, identities as idn, wire
from .control import evidence, migration, releases
from .gateway import delivery, trust
from .storage import Storage


def read_regular(path: Path):
    bits = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, bits), "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise c.Rejected("exchange_file", "转运报文须为普通文件")
        return c.parse(source.read(c.MAX_JSON + 1))


def ensure_directory(root: Path) -> None:
    if not stat.S_ISDIR(root.lstat().st_mode):
        raise c.Rejected("exchange_folder", "交换目录需要真实目录")


def exact_collision(path: Path, item: dict) -> None:
    if c.canonical(item) != c.canonical(read_regular(path)):
        raise c.Rejected("exchange_collision", "同一交换名称下已保存不同报文")


def atomic_put(directory: Path, name: str, body: dict) -> dict:
    ensure_directory(directory)
    path = directory / name
    if path.exists():
        exact_collision(path, body)
        return {"path": str(path), "created": False}
    content = c.canonical(body)
    if len(content) > c.MAX_JSON:
        raise c.Rejected("exchange_size", "交换文件正文超过上限")
    fd, temporary = tempfile.mkstemp(prefix=".exchange-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(content + b"\n")
            output.flush()
            os.fsync(output.fileno())
        try:
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError:
            exact_collision(path, body)
            return {"path": str(path), "created": False}
        return {"path": str(path), "created": True}
    finally:
        os.unlink(temporary)


def filename(kind: str, code: str, *spans: int) -> str:
    c.identifier(code)
    parts = [kind, code, *(str(c.seq(number)) for number in spans)]
    return ".".join(parts) + ".json"


def check_name(path: Path, expected: str) -> None:
    if path.name != expected:
        raise c.Rejected("exchange_name", "报文文件名与签名范围或顺序不匹配")


def inbound_plan(store: Storage, path: Path, key: bytes, now: int, *,
                 refuse: bool, report_key: bytes | None = None) -> dict:
    item = read_regular(path)
    with store.transact(now) as tx:
        # 先按信任状态核验信封：已转换网关在此直接拒绝旧格式签发材料。
        body, _ = delivery.manifest_packet(item, key, tx)
        check_name(path, filename("plan", body["gateway"], body["generation"]))
        return delivery.apply(tx, item, key, refuse=refuse, report_key=report_key)


def outbound_plan(store: Storage, directory: Path, key: bytes, now: int, code: str, generation: int,
                  controller: idn.Signer | None = None) -> dict:
    with store.transact(now, writable=False) as tx:
        item = releases.packet(tx, code, generation, key, controller)
    return atomic_put(directory, filename("plan", code, generation), item)


def bounds(packets: list[dict], key: bytes, gateway: str, role: str, extract: Callable) -> tuple[int, int]:
    sequence_numbers = []
    for signed in packets:
        version = wire.envelope_format(signed)
        if version == wire.FORMAT:
            body = wire.receive(signed, role, key)
        else:
            body = signed["payload"]
        if body.get("gateway") != gateway:
            raise c.Rejected("wrong_gateway", "转包中存在其他网关的报文")
        sequence_numbers.extend(extract(body))
    return contiguous(sequence_numbers)


def contiguous(ids: list[int]) -> tuple[int, int]:
    if not ids or any(type(value) is not int for value in ids):
        raise c.bad("转包序号无效")
    first, last = ids[0], ids[-1]
    c.seq(first)
    c.seq(last)
    if any(value != first + offset for offset, value in enumerate(ids)):
        raise c.Rejected("exchange_gap", "同一转包的序号需要按升序连续排列")
    return first, last


def outbound_observations(store: Storage, directory: Path, key: bytes, now: int, limit: int) -> dict:
    with store.transact(now, writable=False) as tx:
        result = delivery.outbox(tx, key, limit)
    packets = result["packets"]
    if not packets:
        return {"path": None, "count": 0, "more": False}
    code = result["gateway"]
    first, last = bounds(packets, key, code, "gateway", lambda item: [item.get("sequence")])
    body = {"gateway": code, "packets": packets}
    saved = atomic_put(directory, filename("upload", code, first, last), body)
    return {**saved, "count": len(packets), "first": first, "last": last, "more": result["more"]}


def inbound_observations(store: Storage, path: Path, directory: Path, key: bytes, now: int,
                         controller: idn.Signer | None = None) -> dict:
    imported = c.object_of(read_regular(path), {"gateway": c.identifier, "packets": wire.bounded_batch})
    packets = imported["packets"]
    code = imported["gateway"]
    first, last = bounds(packets, key, code, "gateway", lambda item: [item.get("sequence")])
    check_name(path, filename("upload", code, first, last))
    with store.transact(now) as tx:
        result = evidence.receive_batch(tx, code, packets, key, controller)
    saved = atomic_put(directory, filename("confirm", code, first, last), result["confirmation"])
    return {**saved, "count": len(packets), "replayed": sum(row["replayed"] for row in result["receipts"])}


def inbound_confirmation(store: Storage, path: Path, key: bytes, now: int) -> dict:
    message = read_regular(path)
    with store.transact(now) as tx:
        raw = trust.open_controller(tx, message, key)
        data = c.object_of(raw, {
            "gateway": c.identifier, "kind": c.choice("upload_confirmation"),
            "receipts": c.many(delivery.receipt_item, 1, delivery.MAX_EXPORT),
        })
        first, last = contiguous([row["sequence"] for row in data["receipts"]])
        check_name(path, filename("confirm", data["gateway"], first, last))
        return delivery.synchronize(tx, message, key)


def outbound_trust_request(store: Storage, directory: Path, key: bytes, report_key: bytes, now: int) -> dict:
    """网关侧生成转换请求：声明新报送身份与本地旧报文收尾序号。"""
    with store.transact(now, writable=False) as tx:
        node = delivery.verify_appliance(tx, key)
        signer = idn.Signer.from_seed(report_key)
        body = {
            "kind": "trust_request",
            "gateway": node["code"],
            "cutoff_sequence": node["stream_head"],
            "report_public": signer.public.hex(),
            "report_key_id": idn.report_key_id(signer.public, node["code"]),
            "legacy_key_id": node["key_id"],
            "requested_at": tx.now,
        }
        envelope = wire.send_v2(body, "gateway", signer, body["report_key_id"])
    saved = atomic_put(directory, filename("trust-request", node["code"], node["stream_head"]), envelope)
    return {**saved, "gateway": node["code"], "cutoff_sequence": node["stream_head"],
            "report_key_id": body["report_key_id"]}


def inbound_trust_request(store: Storage, path: Path, key: bytes, controller: idn.Signer,
                          directory: Path, now: int) -> dict:
    envelope = read_regular(path)
    with store.transact(now) as tx:
        result = migration.accept_request(tx, envelope, controller)
    saved = atomic_put(
        directory,
        filename("trust-bundle", result["gateway"], result["cutoff_sequence"]),
        result["bundle"],
    )
    return {**saved, "gateway": result["gateway"], "cutoff_sequence": result["cutoff_sequence"],
            "controller_key_id": result["controller_key_id"]}


def inbound_trust_bundle(store: Storage, path: Path, key: bytes, controller_public: bytes,
                         report_key: bytes, now: int) -> dict:
    bundle = read_regular(path)
    with store.transact(now) as tx:
        result = trust.install(tx, bundle, controller_public, key)
        node = delivery.appliance(tx)
        trust.report_signer(tx, report_key)
        record = trust.row(tx)
        ack = delivery.append(tx, node, key, "trust_ack", {
            "report_key_id": record["report_key_id"],
            "bundle_fingerprint": record["bundle_fingerprint"],
            "cutoff_sequence": record["cutoff_sequence"],
        }, report_key)
    return {"trust": result, "outbox_sequence": ack["payload"]["sequence"]}
