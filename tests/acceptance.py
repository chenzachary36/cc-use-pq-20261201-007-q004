from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from support import FIXTURE, NORTH, flow


def check(flag, message):
    if not flag:
        raise RuntimeError(message)


class Exercise:
    def __init__(self, root):
        self.root = root
        self.control = root / "control.sqlite"
        self.edge = root / "gateway.sqlite"
        self.keys = root / "keys"
        self.keys.mkdir()
        self.sandbox = root / "exchange"
        self.sandbox.mkdir()
        self.key = self.keys / "north-edge.secret"

    def call(self, *args):
        result = subprocess.run([sys.executable, "-B", "-m", "campusguard", *map(str, args)],
                                check=True, capture_output=True, text=True, timeout=8)
        return json.loads(result.stdout)

    def dump(self, filename, value):
        path = self.root / filename
        path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
        return path

    def ctl(self, *args):
        return self.call("control", "--db", self.control, *args)

    def node(self, *args):
        return self.call("gateway", "--db", self.edge, *args, "--key", self.key)

    def exchange(self, action, role, *args):
        return self.call("exchange", action, "--db", self.control if role == "control" else self.edge,
                         "--key", self.key, *args)

    def ctl_exchange(self, action, *args):
        return self.call("exchange", action, "--db", self.control, "--key", self.key, *args)

    def node_exchange(self, action, *args):
        return self.call("exchange", action, "--db", self.edge, "--key", self.key, *args)

    def setup(self):
        self.ctl("init")
        self.call("gateway", "--db", self.edge, "init")
        self.call("new-key", self.key)
        self.call("new-key", self.keys / "south-edge.secret")
        ready = self.ctl("catalog-import", "--input", FIXTURE, "--keys", self.keys)
        check(len(ready["gateways"]) == 2, "课程目录缺少校区网关")
        check(self.node("enroll", NORTH)["generation"] == 0, "网关初始状态有未授权策略")

    def release(self):
        now = int(time.time())
        item = {
            "release": "training-week", "note": "校企课程当日通讯",
            "from": now - 30, "until": now + 300,
            "targets": [NORTH],
            "grants": [{"segment": "north-lab", "endpoint": "render-service", "from": now - 5, "until": now + 240}],
        }
        self.ctl("draft", "--input", self.dump("training.json", item))
        review = self.ctl("review", item["release"], NORTH)
        approved = {"release": item["release"], "gateway": NORTH, "reviewer": "网安值班", "rationale": "已核对课期",
                    "approval_digest": review["approval_digest"]}
        self.ctl("approve", "--input", self.dump("approve.json", approved))
        plan = self.ctl("schedule", item["release"])["deliveries"][0]
        check(plan["state"] == "pending", "策略未经网关收录已确认")
        exported = self.exchange("send-plan", "control", NORTH, plan["generation"], "--folder", self.sandbox)
        self.exchange("take-plan", "gateway", "--input", exported["path"])
        status = self.ctl("status", NORTH)
        check(status["deployments"][0]["state"] == "pending", "控制端未收到有效确认")
        return plan

    def transfer(self):
        permitted = self.node("sample", "--input", self.dump("samples.json", [flow(), flow(tls_verified=False)]))
        check([x["allow"] for x in permitted["decisions"]] == [True, False], "未区分已核实的 TLS 会话与未核实的会话")
        self.node("record", "--input", self.dump("outside.json", [
            {"actual": "allow", "flow": flow(address="198.51.100.190")},
        ]))
        self.node("heartbeat")
        batch = self.exchange("send-reports", "gateway", "--folder", self.sandbox)
        sent = self.exchange("take-reports", "control", "--input", batch["path"], "--folder", self.sandbox)
        sent_again = self.exchange("take-reports", "control", "--input", batch["path"], "--folder", self.sandbox)
        check(sent_again["replayed"] == batch["count"], "重复上传添加了新证据")
        finished = self.exchange("take-confirmation", "gateway", "--input", sent["path"])
        check(finished["remaining"] == 0, "收录证明未清理本地缓存")
        return finished

    def verify(self, plan, synchronization):
        chain = self.ctl("delivery-chain", NORTH, plan["generation"])
        check(chain["delivery"]["state"] == "applied" and chain["receipt"]["sequence"] == 1, "缺少关联的真实收录")
        findings = self.ctl("triage", "--site", "north-school")["open"]
        check(len(findings) == 1 and findings[0]["code"] == "unexpected_allow", "未发现实际裁决偏差")
        check(findings[0]["context"]["source_prefix"] == "192.0.2.0/24", "报告中的源地址未做网段化")
        self.ctl("resolve", findings[0]["id"], "已对照课程访问策略")
        check(not self.ctl("triage")["open"], "已处理异常仍显示在开放队列")
        archive = self.root / "before-backup.sqlite"
        report = self.ctl("backup", "--output", archive)
        inspected = self.call("control", "--db", archive, "inspect-archive")
        check(report["counts"] == inspected["counts"], "备份内容与一致性检查结果不符")
        return {
            "confirmed_generation": chain["delivery"]["generation"],
            "accepted_packets": synchronization["acknowledged"],
            "finding": findings[0]["code"],
            "source_prefix": findings[0]["context"]["source_prefix"],
            "archive_evidence_count": inspected["counts"]["receipt"],
        }

    def cutover(self):
        """通过文件转运完成一次真实的签名身份转换与旧队列收尾。"""
        controller_key = self.keys / "controller.signer"
        controller_public = self.keys / "controller.public"
        report_key = self.keys / "north-report.signer"
        self.call("new-signer", controller_key, "--public", controller_public)
        self.call("new-signer", report_key)

        # 转换前先产生一份断网期间的真实旧报文，模拟带回的旧队列。
        self.node("heartbeat")
        before = self.ctl("trust-progress", NORTH)
        check(before["trust_state"] == "legacy", "未转换网关不应显示转换状态")

        request = self.node_exchange("send-trust-request", "--report-key", report_key,
                                     "--folder", self.sandbox)
        check(request["cutoff_sequence"] >= 1, "转换请求未冻结旧报文收尾范围")
        bundle = self.ctl_exchange("take-trust-request", "--input", request["path"],
                                   "--signing-key", controller_key, "--folder", self.sandbox)
        check(bundle["controller_key_id"], "信任包缺少控制端签名身份")
        installed = self.node_exchange("take-trust-bundle", "--input", bundle["path"],
                                       "--report-key", report_key,
                                       "--controller-public", controller_public)
        check(installed["trust"]["trust_state"] == "cutover", "网关未进入转换中间态")

        # 已转换设备拒绝旧格式的新下发。
        legacy_plan = self.sandbox / "legacy-plan.json"
        legacy_plan.write_text(json.dumps({
            "format": 1, "payload": {"kind": "manifest"},
            "tag": "0" * 64,
        }), encoding="utf-8")
        rejected = subprocess.run(
            [sys.executable, "-B", "-m", "campusguard", "exchange", "take-plan",
             "--db", self.edge, "--key", self.key, "--input", legacy_plan],
            capture_output=True, text=True, timeout=8,
        )
        check(rejected.returncode == 2 and "legacy_issuer_retired" in rejected.stderr,
              "已转换网关接受了旧格式签发材料")

        # 旧队列（v1）与 trust_ack（v2）一并交付，重送不占新序号。
        batch = self.node_exchange("send-reports", "--folder", self.sandbox)
        first = self.ctl_exchange("take-reports", "--input", batch["path"],
                                  "--signing-key", controller_key, "--folder", self.sandbox)
        again = self.ctl_exchange("take-reports", "--input", batch["path"],
                                  "--signing-key", controller_key, "--folder", self.sandbox)
        check(again["replayed"] == batch["count"], "旧报文重送占用了新序号")
        self.node_exchange("take-confirmation", "--input", first["path"])

        # 转换后的新观测走 v2 报送身份。
        self.node("sample", "--report-key", report_key,
                  "--input", self.dump("new-samples.json", [flow()]))
        new_batch = self.node_exchange("send-reports", "--folder", self.sandbox)
        upload_file = Path(new_batch["path"])
        upload_body = json.loads(upload_file.read_text(encoding="utf-8"))
        check(all(packet["format"] == 2 for packet in upload_body["packets"]),
              "转换后的新报文未使用 v2 报送身份")
        collected = self.ctl_exchange("take-reports", "--input", new_batch["path"],
                                      "--signing-key", controller_key, "--folder", self.sandbox)
        self.node_exchange("take-confirmation", "--input", collected["path"])

        # 新代际策略必须用控制端签名身份签发。
        now = int(time.time())
        item = {
            "release": "post-cutover", "note": "转换后课程通讯",
            "from": now - 30, "until": now + 300, "targets": [NORTH], "grants": [],
        }
        self.ctl("draft", "--input", self.dump("post.json", item))
        review = self.ctl("review", item["release"], NORTH)
        self.ctl("approve", "--input", self.dump("post-approve.json", {
            "release": item["release"], "gateway": NORTH, "reviewer": "网安值班",
            "rationale": "转换后复核", "approval_digest": review["approval_digest"],
        }))
        generation = self.ctl("schedule", item["release"])["deliveries"][0]["generation"]
        missing = subprocess.run(
            [sys.executable, "-B", "-m", "campusguard", "control", "--db", self.control,
             "packet", NORTH, str(generation), "--key", self.key],
            capture_output=True, text=True, timeout=8,
        )
        check(missing.returncode == 2 and "controller_key_required" in missing.stderr,
              "缺少控制端私钥时不应能为转换后的网关注销策略")
        plan = self.ctl_exchange("send-plan", NORTH, str(generation),
                                 "--signing-key", controller_key, "--folder", self.sandbox)
        applied = self.node_exchange("take-plan", "--input", plan["path"],
                                     "--report-key", report_key)
        check(applied["result"] == "applied", "转换后策略未成功应用")
        applied_batch = self.node_exchange("send-reports", "--folder", self.sandbox)
        applied_receipt = self.ctl_exchange("take-reports", "--input", applied_batch["path"],
                                            "--signing-key", controller_key, "--folder", self.sandbox)
        self.node_exchange("take-confirmation", "--input", applied_receipt["path"])

        # 旧队列收尾后关闭旧信任。
        progress = self.ctl("trust-progress", NORTH)
        check(progress["legacy_outstanding"] == 0, "旧队列仍显示待补报文")
        self.ctl("trust-retire", NORTH)
        node_retire = self.node("trust-retire")
        check(node_retire["trust_state"] == "retired", "网关本地旧信任未关闭")
        self.node("trust-status")
        fleet = self.ctl("trust-fleet")
        check(any(g["trust_state"] == "retired" and g["gateway"] == NORTH for g in fleet["gateways"]),
              "转换进度总览缺少退役网关")
        return {"cutoff_sequence": bundle["cutoff_sequence"],
                "trust_state": node_retire["trust_state"]}


def main():
    with tempfile.TemporaryDirectory() as folder:
        scenario = Exercise(Path(folder))
        scenario.setup()
        release = scenario.release()
        synchronization = scenario.transfer()
        verified = scenario.verify(release, synchronization)
        cutover = scenario.cutover()
        print(json.dumps({**verified, **cutover}, ensure_ascii=False))


if __name__ == "__main__":
    main()
