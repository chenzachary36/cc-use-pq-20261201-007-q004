from __future__ import annotations

import secrets

from . import codec as c, identities as idn, wire
from .control import inventory, ledger, migration, releases
from .gateway import delivery, trust
from .storage import Tx, unpack

CHALLENGE_MAX = 20 * 60
MAX_PARALLEL = 12


def request(tx: Tx, code: str, key: bytes, mode: str, lifetime: int,
            controller: idn.Signer | None = None) -> dict:
    inventory.verified_gateway(tx, code, key)
    if tx.one("SELECT count(*) AS n FROM checkup WHERE gateway=? AND replied_at IS NULL AND until>?",
              (code, tx.now))["n"] >= MAX_PARALLEL:
        raise c.Rejected("checkup_capacity", "该网关有过多未完成的状态核对")
    nonce = secrets.token_hex(32)
    until = c.stamp(tx.now + c.integer(60, CHALLENGE_MAX)(lifetime))
    c.choice("delivery", "archive")(mode)
    tx.run("INSERT INTO checkup(challenge,gateway,issued_at,until,mode) VALUES (?,?,?,?,?)",
           (nonce, code, tx.now, until, mode))
    ledger.write(tx, "checkup_requested", code, {"mode": mode, "until": until})
    body = {
        "kind": "checkup_request", "gateway": code, "nonce": nonce,
        "issued_at": tx.now, "until": until, "mode": mode,
    }
    record = migration.record(tx, code)
    if record is None:
        return wire.send(body, "controller", key)
    if controller is None:
        raise c.Rejected("controller_key_required", "转换后的网关需要控制端签名私钥来发起状态核对")
    return wire.send_v2(body, "controller", controller, record["controller_key_id"])


def request_body(envelope, key: bytes, tx: Tx) -> dict:
    payload = trust.open_controller(tx, envelope, key)
    return c.object_of(payload, {
        "kind": c.choice("checkup_request"), "gateway": c.identifier, "nonce": c.hexdigest,
        "issued_at": c.stamp, "until": c.stamp, "mode": c.choice("delivery", "archive"),
    })


def respond(tx: Tx, envelope, key: bytes, report_key: bytes | None = None) -> dict:
    challenge = request_body(envelope, key, tx)
    node = delivery.verify_appliance(tx, key)
    if challenge["gateway"] != node["code"]:
        raise c.Rejected("wrong_gateway", "状态核对不属于本地网关")
    if not challenge["issued_at"] <= tx.now < challenge["until"]:
        raise c.Rejected("checkup_expired", "状态核对不在有效期内")
    current = delivery.current(tx, node)
    body = {
        "kind": "checkup_response", "gateway": node["code"], "nonce": challenge["nonce"], "checked_at": tx.now,
        "generation": node["generation"], "digest": current["digest"] if current else None,
        "stream_head": node["stream_head"], "acknowledged": node["acknowledged"], "hold": bool(node["hold"]),
        "trust_state": trust.state(tx), "cutoff_sequence": trust.status(tx)["cutoff_sequence"],
    }
    return trust.send_outgoing(tx, body, key, report_key)


_RESPONSE_FIELDS = {
    "kind": c.choice("checkup_response"), "gateway": c.identifier, "nonce": c.hexdigest, "checked_at": c.stamp,
    "generation": c.integer(0, c.MAX_INT), "digest": c.nullable(c.hexdigest),
    "stream_head": c.integer(0, c.MAX_INT), "acknowledged": c.integer(0, c.MAX_INT), "hold": c.boolean,
}


def _response_gateway(envelope: dict) -> str:
    payload = envelope.get("payload")
    if type(payload) is not dict or type(payload.get("gateway")) is not str:
        raise c.bad("状态证明缺少网关编号")
    return c.identifier(payload["gateway"])


def _validate_response(payload: dict, *, trust_fields: bool = True) -> dict:
    schema = dict(_RESPONSE_FIELDS)
    if trust_fields:
        schema["trust_state"] = c.choice(*trust.TRUST_STATES)
        schema["cutoff_sequence"] = c.integer(0, c.MAX_INT)
    elif "trust_state" in payload or "cutoff_sequence" in payload:
        # 兼容同一网关在转换边界前后产生的状态证明：v1 路径忽略新增信任字段。
        payload = {key: value for key, value in payload.items()
                   if key not in ("trust_state", "cutoff_sequence")}
    body = c.object_of(payload, schema)
    if body["acknowledged"] > body["stream_head"] or bool(body["generation"]) != (body["digest"] is not None):
        raise c.bad("状态证明的代际或收录进度存在矛盾")
    return body


def assessment(tx: Tx, gateway, body: dict) -> dict:
    expected = gateway["active_plan"] or 0
    reported = body["generation"]
    existing = releases.deployment(tx, gateway["code"], reported) if reported else None
    consistent = existing is not None and existing["digest"] == body["digest"]
    report_head = body["stream_head"]
    control_head = gateway["stream_head"]
    if reported == expected and (reported == 0 or consistent):
        policy_status = "same_generation"
    elif consistent and existing["state"] == "pending":
        policy_status = "application_receipt_needed"
    elif consistent:
        policy_status = "known_but_inactive_generation"
    else:
        policy_status = "unknown_configuration"
    if report_head < control_head:
        stream = "gateway_behind"
    elif body["acknowledged"] > control_head:
        stream = "controller_missing_acknowledged_evidence"
    elif report_head > control_head:
        stream = "gateway_has_uncollected_evidence"
    elif body["acknowledged"] < control_head:
        stream = "confirmation_unreceived"
    else:
        stream = "same_boundary"
    answer = {
        "policy_status": policy_status, "stream_status": stream,
        "expected_generation": expected, "reported_generation": reported,
        "controller_head": control_head, "gateway_head": report_head, "gateway_confirmed": body["acknowledged"],
        "gateway_hold": body["hold"],
    }
    if "trust_state" in body:
        answer["gateway_trust_state"] = body["trust_state"]
        answer["gateway_cutoff"] = body["cutoff_sequence"]
    return answer


def _open_response(tx: Tx, envelope, key: bytes, code: str) -> dict:
    version = wire.envelope_format(envelope)
    record = migration.record(tx, code)
    if version == wire.FORMAT:
        if record is not None and record["state"] == migration.RETIRED:
            raise c.Rejected("legacy_issuer_retired", "该网关旧信任已退役，旧格式状态证明不再接受")
        payload = wire.receive(envelope, "gateway", key)
        return _validate_response(payload, trust_fields=False)
    if record is None:
        raise c.Rejected("trust_not_established", "网关尚未转换，不能接受 v2 状态证明")
    public = bytes.fromhex(record["report_public"])
    payload = wire.verify_v2(envelope, "gateway", public, record["report_key_id"])
    return _validate_response(payload)


def _response_gateway(envelope: dict) -> str:
    payload = envelope.get("payload")
    if type(payload) is not dict or type(payload.get("gateway")) is not str:
        raise c.bad("状态证明缺少网关编号")
    return c.identifier(payload["gateway"])


def verify(tx: Tx, envelope, key: bytes) -> dict:
    code = _response_gateway(envelope)
    report = _open_response(tx, envelope, key, code)
    gateway = inventory.verified_gateway(tx, report["gateway"], key)
    found = tx.one("SELECT * FROM checkup WHERE gateway=? AND challenge=?", (gateway["code"], report["nonce"]))
    if found is None:
        raise c.missing("状态核对请求")
    fingerprint = c.digest(envelope)
    if found["replied_at"] is not None:
        if found["fingerprint"] != fingerprint:
            raise c.Rejected("checkup_conflict", "状态核对已经收录另一份结果")
        return {**unpack(found["assessment"]), "replayed": True}
    if not found["issued_at"] <= report["checked_at"] <= tx.now < found["until"]:
        raise c.Rejected("checkup_expired", "状态证明未在本次核对时段内收录")
    answer = {
        "gateway": gateway["code"], "mode": found["mode"], "checked_at": report["checked_at"],
        **assessment(tx, gateway, report), "replayed": False,
    }
    tx.run(
        "UPDATE checkup SET replied_at=?,fingerprint=?,assessment=? WHERE challenge=?",
        (tx.now, fingerprint, c.dump(answer), found["challenge"]),
    )
    ledger.write(tx, "checkup_recorded", gateway["code"], {
        "stream_status": answer["stream_status"], "policy_status": answer["policy_status"],
    })
    return answer


def prune(tx: Tx, *, through: int, limit: int) -> dict:
    if through > tx.now:
        raise c.bad("只可清理已过期的待核对请求")
    result = tx.run(
        "DELETE FROM checkup WHERE challenge IN (SELECT challenge FROM checkup "
        "WHERE replied_at IS NULL AND until<=? ORDER BY until,challenge LIMIT ?)", (through, limit),
    )
    return {"cleared": result.rowcount, "through": through}
