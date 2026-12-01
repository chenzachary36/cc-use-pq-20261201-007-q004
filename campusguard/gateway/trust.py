"""网关侧签名信任状态机与信封分发。

状态：

* legacy：未安装信任包，沿用每网关一把共享密钥的 v1 HMAC 信封；
* cutover：已确认新信任（控制端 Ed25519 公钥与本网关报送公钥），
  新报文一律 v2，仅允许 cutoff_sequence 之内尚未收录的真实 v1 旧报文；
* retired：旧队列已补齐并经操作人关闭，v1 报文全部拒绝。
"""
from __future__ import annotations

import hmac

from .. import codec as c, identities as idn, wire
from ..storage import Tx
from . import delivery

LEGACY = "legacy"
CUTOVER = "cutover"
RETIRED = "retired"
TRUST_STATES = (LEGACY, CUTOVER, RETIRED)


def row(tx: Tx):
    return tx.one("SELECT * FROM trust WHERE id=1")


def state(tx: Tx) -> str:
    record = row(tx)
    return record["state"] if record is not None else LEGACY


def status(tx: Tx) -> dict:
    node = delivery.appliance(tx)
    record = row(tx)
    if record is None:
        return {
            "trust_state": LEGACY, "cutoff_sequence": 0, "report_key_id": None,
            "controller_key_id": None, "legacy_pending": node["stream_head"] - node["acknowledged"],
            "legacy_remaining": node["stream_head"],
        }
    remaining = max(0, record["cutoff_sequence"] - node["acknowledged"])
    return {
        "trust_state": record["state"],
        "cutoff_sequence": record["cutoff_sequence"],
        "report_key_id": record["report_key_id"],
        "report_public_fingerprint": record["report_public_fingerprint"],
        "controller_key_id": record["controller_key_id"],
        "controller_public_fingerprint": record["controller_public_fingerprint"],
        "legacy_pending": node["stream_head"] - node["acknowledged"],
        "legacy_remaining": remaining,
        "installed_at": record["installed_at"],
        "retired_at": record["retired_at"],
    }


def report_signer(tx: Tx, report_key: bytes | None) -> idn.Signer:
    record = row(tx)
    if record is None:
        raise c.Rejected("legacy_trust", "该网关尚未安装新信任包，仍使用共享密钥")
    if report_key is None:
        raise c.Rejected("report_key_required", "转换后的网关需要报送签名私钥")
    signer = idn.Signer.from_seed(report_key)
    if not hmac.compare_digest(signer.public.hex(), record["report_public"]) \
            or not hmac.compare_digest(signer.fingerprint, record["report_public_fingerprint"]) \
            or not hmac.compare_digest(idn.report_key_id(signer.public, delivery.appliance(tx)["code"]),
                                       record["report_key_id"]):
        raise c.Rejected("wrong_key", "报送私钥与已确认的网关签名身份不匹配")
    return signer


def send_outgoing(tx: Tx, payload: dict, legacy_key: bytes, report_key: bytes | None) -> dict:
    """网关发出报文：转换后必须使用报送 Ed25519 身份。"""
    record = row(tx)
    if record is None:
        return wire.send(payload, "gateway", legacy_key)
    signer = report_signer(tx, report_key)
    return wire.send_v2(payload, "gateway", signer, record["report_key_id"])


def open_controller(tx: Tx, message: object, legacy_key: bytes) -> dict:
    """核验控制端来件（策略、状态请求、收录凭证），按信任状态分发。"""
    version = wire.envelope_format(message)
    record = row(tx)
    if record is None:
        if version != wire.FORMAT:
            raise c.Rejected("trust_not_installed", "网关尚未转换，不能接受 v2 签发材料")
        return wire.receive(message, "controller", legacy_key)
    if version != wire.FORMAT_V2:
        # 已转换网关收到迟到的旧认证材料，绝不因此退回旧信任。
        raise c.Rejected("legacy_issuer_retired", "该网关已确认新信任，旧格式签发材料一律拒绝")
    public = bytes.fromhex(record["controller_public"])
    return wire.verify_v2(message, "controller", public, record["controller_key_id"])

def install(tx: Tx, envelope: dict, controller_public: bytes, legacy_key: bytes) -> dict:
    """安装经控制端签名的信任包，建立可核验的旧报文收尾范围。"""
    node = delivery.verify_appliance(tx, legacy_key)
    if row(tx) is not None:
        raise c.Rejected("trust_installed", "该网关已经完成信任转换，不能重复安装")
    controller_kid = idn.controller_key_id(controller_public)
    bundle = wire.verify_v2(envelope, "controller", controller_public, controller_kid)
    body = c.object_of(bundle, {
        "kind": c.choice("trust_bundle"),
        "gateway": c.identifier,
        "cutoff_sequence": c.integer(0, c.MAX_INT),
        "legacy_key_id": c.hexdigest,
        "report_public": c.hexdigest,
        "report_key_id": c.hexdigest,
        "controller_key_id": c.hexdigest,
        "issued_at": c.stamp,
    })
    if body["gateway"] != node["code"]:
        raise c.Rejected("wrong_gateway", "信任包不属于该网关")
    if not hmac.compare_digest(body["legacy_key_id"], node["key_id"]):
        raise c.Rejected("wrong_key", "信任包绑定的旧身份与本网关不符")
    if not hmac.compare_digest(body["controller_key_id"], controller_kid):
        raise c.Rejected("controller_mismatch", "信任包的控制端身份与本地导入的公钥不符")
    report_public = bytes.fromhex(body["report_public"])
    if not hmac.compare_digest(idn.report_key_id(report_public, node["code"]), body["report_key_id"]):
        raise c.Rejected("report_identity_mismatch", "报送公钥与其派生身份不一致")
    # 收尾范围必须覆盖网关本地已经真实生成的全部旧报文序号。
    if body["cutoff_sequence"] < node["stream_head"]:
        raise c.Rejected("cutoff_too_small", "收尾范围未覆盖网关已经生成的报文序号")
    tx.run(
        "INSERT INTO trust(id,state,controller_public,controller_public_fingerprint,controller_key_id,"
        "report_public,report_public_fingerprint,report_key_id,legacy_key_id,cutoff_sequence,"
        "installed_at,bundle_fingerprint) VALUES (1,'cutover',?,?,?,?,?,?,?,?,?,?)",
        (
            controller_public.hex(), idn.key_fingerprint(controller_public), controller_kid,
            body["report_public"], idn.key_fingerprint(report_public),
            body["report_key_id"], body["legacy_key_id"], body["cutoff_sequence"], tx.now,
            c.digest(envelope),
        ),
    )
    return {**status(tx), "installed": True}


def retire(tx: Tx) -> dict:
    """旧队列补齐后关闭旧信任；之后任何 v1 报文都不再被接受。"""
    record = row(tx)
    if record is None:
        raise c.Rejected("trust_not_installed", "网关尚未安装信任包")
    node = delivery.appliance(tx)
    if node["acknowledged"] < record["cutoff_sequence"]:
        raise c.Rejected(
            "legacy_queue_open",
            f"旧队列仍有 {record['cutoff_sequence'] - node['acknowledged']} 份报文未收录，不能关闭旧信任",
        )
    if record["state"] == RETIRED:
        return {**status(tx), "replayed": True}
    tx.run("UPDATE trust SET state='retired',retired_at=? WHERE id=1", (tx.now,))
    return {**status(tx), "replayed": False}
