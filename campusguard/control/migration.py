"""控制端的网关签名身份转换账本。

每台网关的转换分两步落账：

1. ``accept_request``：核验网关用新报送身份签名的转换请求，冻结该网关
   可核验的旧报文收尾序号 cutoff_sequence，并签发信任包；
2. 网关安装信任包后回送 ``trust_ack``（v2 报文，经正常收录流程进入 receipt），
   由 ``acknowledge`` 登记，状态进入 cutover。

旧共享密钥的签发能力在 cutoff 内的旧报文全部收录后，由 ``retire`` 显式退役。
"""
from __future__ import annotations

import hmac

from .. import codec as c, identities as idn, wire
from ..storage import Tx
from . import inventory, ledger
from .gateway_packets import parse_gateway

LEGACY = "legacy"
CUTOVER = "cutover"
RETIRED = "retired"


def record(tx: Tx, code: str):
    return tx.one("SELECT * FROM trust_migration WHERE gateway=?", (code,))


def _request_body(envelope: dict) -> dict:
    return c.object_of(envelope, {
        "kind": c.choice("trust_request"),
        "gateway": c.identifier,
        "cutoff_sequence": c.integer(0, c.MAX_INT),
        "report_public": c.hexdigest,
        "report_key_id": c.hexdigest,
        "legacy_key_id": c.hexdigest,
        "requested_at": c.stamp,
    })


def accept_request(tx: Tx, envelope: dict, controller: idn.Signer) -> dict:
    """核验转换请求并签发绑定收尾范围的信任包。"""
    version = wire.envelope_format(envelope)
    if version != wire.FORMAT_V2:
        raise c.Rejected("legacy_issuer_retired", "转换请求必须使用新的报送签名身份")
    body = _request_body(envelope["payload"])
    code = body["gateway"]
    gateway = inventory.gateway_record(tx, code)
    if record(tx, code) is not None:
        raise c.Rejected("migration_exists", "该网关已有转换记录，不能重复发起")
    if not hmac.compare_digest(body["legacy_key_id"], gateway["key_id"]):
        raise c.Rejected("wrong_key", "转换请求绑定的旧身份与登记网关不符")
    report_public = bytes.fromhex(body["report_public"])
    if not hmac.compare_digest(idn.report_key_id(report_public, code), body["report_key_id"]):
        raise c.Rejected("report_identity_mismatch", "报送公钥与其派生身份不一致")
    if tx.one("SELECT 1 FROM trust_migration WHERE report_key_id=?", (body["report_key_id"],)):
        raise c.Rejected("key_in_use", "该报送身份已被其他网关登记")
    # 控制端已经收录到的序号必须落在收尾范围内，否则真实历史会被截断。
    if body["cutoff_sequence"] < gateway["stream_head"]:
        raise c.Rejected("cutoff_too_small", "收尾范围未覆盖控制端已经收录的报文序号")
    controller_public = controller.public
    controller_kid = idn.controller_key_id(controller_public)
    bundle_body = {
        "kind": "trust_bundle",
        "gateway": code,
        "cutoff_sequence": body["cutoff_sequence"],
        "legacy_key_id": body["legacy_key_id"],
        "report_public": body["report_public"],
        "report_key_id": body["report_key_id"],
        "controller_key_id": controller_kid,
        "issued_at": tx.now,
    }
    bundle = wire.send_v2(bundle_body, "controller", controller, controller_kid)
    tx.run(
        "INSERT INTO trust_migration(gateway,state,requested_cutoff,cutoff_sequence,report_public,report_key_id,"
        "controller_key_id,legacy_key_id,request_fingerprint,bundle_fingerprint,created_at) "
        "VALUES (?,'cutover',?,?,?,?,?,?,?,?,?)",
        (
            code, body["cutoff_sequence"], body["cutoff_sequence"], body["report_public"],
            body["report_key_id"], controller_kid, body["legacy_key_id"], c.digest(envelope),
            c.digest(bundle), tx.now,
        ),
    )
    tx.run(
        "UPDATE gateway SET trust_state='cutover',cutoff_sequence=?,report_key_id=? WHERE code=?",
        (body["cutoff_sequence"], body["report_key_id"], code),
    )
    ledger.write(tx, "trust_request_accepted", code, {
        "cutoff_sequence": body["cutoff_sequence"], "report_key_id": body["report_key_id"],
    })
    return {"gateway": code, "bundle": bundle, "cutoff_sequence": body["cutoff_sequence"],
            "controller_key_id": controller_kid}


def acknowledge(tx: Tx, event: dict) -> dict:
    """收录到 trust_ack 后登记新信任已在网关侧生效。"""
    code = event["gateway"]
    migration = record(tx, code)
    if migration is None:
        raise c.Rejected("migration_missing", "控制端没有该网关的转换记录")
    if migration["acknowledged_at"] is not None:
        if migration["bundle_fingerprint"] != event["bundle_fingerprint"]:
            raise c.Rejected("trust_ack_conflict", "转换确认指向另一份信任包")
        return {"gateway": code, "replayed": True}
    if migration["bundle_fingerprint"] != event["bundle_fingerprint"]:
        raise c.Rejected("trust_ack_conflict", "转换确认指向另一份信任包")
    if not hmac.compare_digest(migration["report_key_id"], event["report_key_id"]):
        raise c.Rejected("report_identity_mismatch", "转换确认的报送身份与账本不符")
    tx.run("UPDATE trust_migration SET acknowledged_at=? WHERE gateway=?", (event["at"], code))
    tx.run("UPDATE gateway SET trust_acknowledged_at=? WHERE code=?", (event["at"], code))
    ledger.write(tx, "trust_acknowledged", code, {"sequence": event["sequence"]})
    return {"gateway": code, "replayed": False}


def retire(tx: Tx, code: str) -> dict:
    migration = record(tx, code)
    if migration is None:
        raise c.Rejected("migration_missing", "该网关尚未开始转换")
    gateway = inventory.gateway_record(tx, code)
    if gateway["stream_head"] < migration["cutoff_sequence"]:
        raise c.Rejected(
            "legacy_queue_open",
            f"旧队列仍有 {migration['cutoff_sequence'] - gateway['stream_head']} 份报文未收录，不能关闭旧信任",
        )
    if migration["acknowledged_at"] is None:
        raise c.Rejected("trust_not_acknowledged", "网关尚未回送新信任确认，不能关闭旧信任")
    if migration["state"] == RETIRED:
        return {"gateway": code, "state": RETIRED, "replayed": True}
    tx.run("UPDATE trust_migration SET state='retired',retired_at=? WHERE gateway=?", (tx.now, code))
    tx.run("UPDATE gateway SET trust_state='retired' WHERE code=?", (code,))
    ledger.write(tx, "trust_retired", code, {"cutoff_sequence": migration["cutoff_sequence"]})
    return {"gateway": code, "state": RETIRED, "replayed": False}


def progress(tx: Tx, code: str) -> dict:
    gateway = inventory.gateway_record(tx, code)
    migration = record(tx, code)
    base = {
        "gateway": code,
        "trust_state": gateway["trust_state"],
        "stream_head": gateway["stream_head"],
        "cutoff_sequence": gateway["cutoff_sequence"],
        "legacy_outstanding": max(0, gateway["cutoff_sequence"] - gateway["stream_head"]),
    }
    if migration is None:
        return {**base, "report_key_id": None, "controller_key_id": None,
                "acknowledged_at": None, "retired_at": None}
    return {
        **base,
        "report_key_id": migration["report_key_id"],
        "controller_key_id": migration["controller_key_id"],
        "requested_cutoff": migration["requested_cutoff"],
        "acknowledged_at": migration["acknowledged_at"],
        "retired_at": migration["retired_at"],
    }


def fleet_progress(tx: Tx, after: str, limit: int) -> dict:
    rows = tx.rows("SELECT code FROM gateway WHERE code>? ORDER BY code LIMIT ?", (after, limit + 1))
    items = [progress(tx, row["code"]) for row in rows[:limit]]
    return {"gateways": items, "next": items[-1]["gateway"] if len(rows) > limit else None}


def verify_gateway_envelope(tx: Tx, code: str, envelope: dict, legacy_key: bytes) -> dict:
    """按网关转换状态核验报送报文，并强制旧报文收尾范围。"""
    gateway = inventory.gateway_record(tx, code)
    version = wire.envelope_format(envelope)
    migration = record(tx, code)
    if version == wire.FORMAT:
        if migration is not None and migration["state"] == RETIRED:
            raise c.Rejected("legacy_issuer_retired", "该网关旧信任已退役，旧格式报文不再接受")
        payload = wire.receive(envelope, "gateway", legacy_key)
        if migration is not None and payload["sequence"] > migration["cutoff_sequence"]:
            raise c.Rejected("legacy_cutoff_exceeded", "旧格式报文序号超出事先认可的收尾范围")
        return payload
    if migration is None or gateway["trust_state"] == LEGACY:
        raise c.Rejected("trust_not_established", "网关尚未转换，不能接受 v2 报送报文")
    public = bytes.fromhex(migration["report_public"])
    payload = wire.verify_v2(envelope, "gateway", public, migration["report_key_id"])
    parse_gateway(payload)  # 先验证正文，再信任其中的身份字段
    if payload.get("report_key_id") is not None and not hmac.compare_digest(
        payload["report_key_id"], migration["report_key_id"]
    ):
        raise c.Rejected("report_identity_mismatch", "v2 报文签名身份与转换账本不符")
    return payload
