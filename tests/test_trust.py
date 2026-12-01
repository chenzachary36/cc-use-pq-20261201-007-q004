from campusguard import checkup, codec, exchange, identities, wire
from campusguard.control import evidence, inventory, migration
from campusguard.gateway import delivery, inspection, trust
from campusguard.storage import Storage

from support import KEYS, NORTH, SOUTH, START, Lab, flow, proposal


class TrustSeparation(Lab):
    def test_ed25519_identity_roundtrip_and_canonical_wire_v2(self):
        controller = identities.Signer.from_seed(self.controller_signer())
        report = identities.Signer.from_seed(self.report_signer())
        envelope = wire.send_v2({"kind": "probe", "v": 1}, "controller", controller,
                                identities.controller_key_id(controller.public))
        self.assertEqual(envelope["format"], 2)
        self.assertEqual(
            wire.verify_v2(envelope, "controller", controller.public,
                           identities.controller_key_id(controller.public)),
            {"kind": "probe", "v": 1},
        )
        # 报送私钥不能核验控制端方向的报文，反之亦然。
        self.failure("bad_signature", wire.verify_v2, envelope, "controller", report.public,
                     identities.controller_key_id(controller.public))
        wrong_id = identities.report_key_id(report.public, NORTH)
        self.failure("unknown_signer", wire.verify_v2, envelope, "controller", controller.public, wrong_id)
        tampered = {**envelope, "signature": "0" * 128}
        self.failure("bad_signature", wire.verify_v2, tampered, "controller", controller.public,
                     identities.controller_key_id(controller.public))

    def test_legacy_gateway_keeps_working_without_any_new_material(self):
        self.deploy(proposal())
        with self.control.transact(START + 5, writable=False) as tx:
            progress = migration.progress(tx, NORTH)
        self.assertEqual(progress["trust_state"], "legacy")
        self.assertEqual(progress["legacy_outstanding"], 0)
        with self.nodes[NORTH].transact(START + 5, writable=False) as tx:
            self.assertEqual(trust.status(tx)["trust_state"], "legacy")

    def test_cutover_freezes_verifiable_cutoff_and_switches_all_new_traffic(self):
        # 转换前先产生两份真实的 v1 旧报文（一条观测、一条心跳）。
        self.deploy(proposal())
        self.sample(START + 10, [flow()])
        self.heartbeat(START + 11)
        queued_before = self.queued(START + 11)
        self.assertTrue(all(item["format"] == 1 for item in queued_before))

        controller_seed, report_seed, _request, accepted, installed = self.begin_cutover(NORTH, START + 12)
        self.assertEqual(accepted["cutoff_sequence"], 3)  # ack + flow + heartbeat
        self.assertEqual(installed["trust_state"], "cutover")
        self.assertEqual(installed["cutoff_sequence"], 3)

        # 安装信任包本身产生一条 v2 的 trust_ack。
        queued = self.queued(START + 12)
        self.assertEqual(queued[-1]["format"], 2)
        self.assertEqual(queued[-1]["payload"]["kind"], "trust_ack")
        # 旧报文仍以 v1 保存在队列中，不能被重签。
        self.assertTrue(all(item["format"] == 1 for item in queued[:-1]))

        # 转换后的新观测必须是 v2 报送身份。
        self.sample(START + 13, [flow()], report_key=report_seed)
        newest = self.queued(START + 13)[-1]
        self.assertEqual(newest["format"], 2)
        signer = identities.Signer.from_seed(report_seed)
        self.assertEqual(newest["signer"], identities.report_key_id(signer.public, NORTH))

    def test_converted_gateway_rejects_legacy_manifest_and_late_old_credentials(self):
        controller_seed, report_seed, _r, accepted, _i = self.begin_cutover(NORTH, START)
        # 用旧共享密钥伪造一份控制端 v1 策略。
        legacy_manifest = wire.send({"kind": "manifest", "manifest": _dummy_manifest(),
                                     "digest": "0" * 64}, "controller", KEYS[NORTH])
        self.failure("legacy_issuer_retired", self.node_apply, legacy_manifest, START, NORTH)
        # 迟到的 v1 收录凭证同样被拒绝，不会退回旧信任。
        old_confirmation = wire.send(
            {"kind": "upload_confirmation", "gateway": NORTH, "receipts": []}, "controller", KEYS[NORTH],
        )
        with self.nodes[NORTH].transact(START) as tx:
            self.failure("legacy_issuer_retired", trust.open_controller, tx, old_confirmation, KEYS[NORTH])
        # 不带报送私钥的新签名操作会被明确拒绝。
        self.failure("report_key_required", self.sample, START + 1, [flow()])

    def test_legacy_queue_drains_only_inside_cutoff_and_replays_keep_sequence(self):
        self.deploy(proposal())
        self.sample(START + 10, [flow()])
        self.heartbeat(START + 11)
        controller_seed, report_seed, _r, accepted, _i = self.begin_cutover(NORTH, START + 12)
        controller = identities.Signer.from_seed(controller_seed)

        # 序号 1 的策略回执已在部署时收录；队列里是 cutoff 内未收录的 2、3 号 v1 报文与 4 号 trust_ack。
        packets = self.queued(START + 12)
        self.assertEqual([item["payload"]["sequence"] for item in packets], [2, 3, 4])
        first_batch = self.send(packets, START + 12, controller=controller)
        self.assertEqual([row["sequence"] for row in first_batch["receipts"]], [2, 3, 4])
        self.assertTrue(all(not row["replayed"] for row in first_batch["receipts"]))
        self.assertEqual(first_batch["confirmation"]["format"], 2)

        # 重送旧 v1 报文：命中已收录指纹，返回原凭证，不占用新序号。
        replay = self.send([packets[0]], START + 13, controller=controller)
        self.assertTrue(replay["receipts"][0]["replayed"])
        self.assertEqual(replay["receipts"][0]["sequence"], 2)
        self.assertEqual(replay["confirmation"]["format"], 2)

        # 超出 cutoff 的伪造 v1 新序号必须被拒绝。
        forged = wire.send({**packets[0]["payload"], "sequence": 99}, "gateway", KEYS[NORTH])
        self.failure("legacy_cutoff_exceeded", self.send, [forged], START + 14,
                     controller=controller)

        # v2 确认凭证能被网关接受并清理队列。
        self.confirm(first_batch, START + 14)
        with self.nodes[NORTH].transact(START + 14, writable=False) as tx:
            status = trust.status(tx)
            self.assertEqual(status["legacy_remaining"], 0)
            self.assertEqual(delivery.appliance(tx)["acknowledged"], 4)

    def test_retire_closes_legacy_trust_and_blocks_every_old_format(self):
        self.deploy(proposal())
        self.sample(START + 10, [flow()])
        controller_seed, report_seed, _r, accepted, _i = self.begin_cutover(NORTH, START + 11)
        controller = identities.Signer.from_seed(controller_seed)
        packets = self.queued(START + 11)
        # 队列末尾是 v2 trust_ack，前面是 cutoff 内未收录的 v1 旧报文。
        self.assertEqual(packets[-1]["payload"]["kind"], "trust_ack")
        self.assertTrue(all(item["format"] == 1 for item in packets[:-1]))
        # 旧队列尚未补齐：控制端与网关都拒绝退役。
        with self.control.transact(START + 11) as tx:
            self.failure("legacy_queue_open", migration.retire, tx, NORTH)
        # 只补 cutoff 内的旧报文，trust_ack 仍未收录。
        result = self.send(packets[:-1], START + 11, controller=controller)
        self.confirm(result, START + 12)
        with self.control.transact(START + 12) as tx:
            self.failure("trust_not_acknowledged", migration.retire, tx, NORTH)
        # 再产生一份 cutoff 之后的 v2 报文，连同 trust_ack 一起补齐。
        self.sample(START + 13, [flow()], report_key=report_seed)
        more = self.send(self.queued(START + 13), START + 13, controller=controller)
        self.confirm(more, START + 14)
        with self.control.transact(START + 14) as tx:
            retired = migration.retire(tx, NORTH)
        self.assertEqual(retired["state"], "retired")
        with self.nodes[NORTH].transact(START + 14) as tx:
            gateway_retired = trust.retire(tx)
        self.assertEqual(gateway_retired["trust_state"], "retired")
        # 退役后任何 v1 报文（即便序号在旧范围内）都被拒绝。
        legacy = wire.send(packets[0]["payload"], "gateway", KEYS[NORTH])
        self.failure("legacy_issuer_retired", self.send, [legacy], START + 15,
                     controller=controller)

    def test_unconverted_gateway_rejects_v2_and_partial_campus_rollout_coexists(self):
        # NORTH 转换，SOUTH 完全不动，两个校区并存。
        self.deploy(proposal(), START, NORTH)
        self.begin_cutover(NORTH, START + 1)
        # SOUTH 仍在 legacy，v2 报送会被拒绝，v1 照常工作。
        report = identities.Signer.from_seed(self.report_signer(SOUTH))
        v2_for_south = wire.send_v2(
            {"kind": "heartbeat", "gateway": SOUTH, "sequence": 1, "at": START + 2,
             "generation": 0, "digest": None, "state": "healthy"},
            "gateway", report, identities.report_key_id(report.public, SOUTH),
        )
        self.failure("trust_not_established", self.send, [v2_for_south], START + 2, SOUTH)
        self.heartbeat(START + 2, SOUTH)
        answer = self.send(self.queued(START + 2, SOUTH), START + 2, SOUTH)
        self.assertEqual(answer["confirmation"]["format"], 1)

    def test_second_generation_policy_uses_controller_signing_identity(self):
        self.deploy(proposal())
        controller_seed, report_seed, _r, accepted, _i = self.begin_cutover(NORTH, START + 1)
        self.freeze(proposal("next-week", grants=[]), START + 100)
        generation = self.plan("next-week", START + 100)[0]["generation"]
        with self.control.transact(START + 100, writable=False) as tx:
            # 没有控制端私钥时不能为转换后的网关注销策略。
            self.failure("controller_key_required", releases_packet, tx, NORTH, generation, KEYS[NORTH])
            packet = releases_packet(tx, NORTH, generation, KEYS[NORTH],
                                     identities.Signer.from_seed(controller_seed))
        self.assertEqual(packet["format"], 2)
        applied = self.node_apply(packet, START + 100, NORTH, report_key=report_seed)
        self.assertEqual(applied["result"], "applied")
        # 新 ack 也是 v2。
        self.assertEqual(self.queued(START + 100)[-1]["format"], 2)

    def test_cutoff_cannot_shrink_below_observed_history(self):
        self.deploy(proposal())
        self.sample(START + 10, [flow()])
        self.flush(START + 10)  # 控制端已收录到序号 2
        report = identities.Signer.from_seed(self.report_signer())
        node_code = NORTH
        small_request = wire.send_v2({
            "kind": "trust_request", "gateway": node_code, "cutoff_sequence": 1,
            "report_public": report.public.hex(),
            "report_key_id": identities.report_key_id(report.public, node_code),
            "legacy_key_id": wire.key_id(KEYS[node_code], node_code), "requested_at": START + 11,
        }, "gateway", report, identities.report_key_id(report.public, node_code))
        with self.control.transact(START + 11) as tx:
            self.failure("cutoff_too_small", migration.accept_request, tx, small_request,
                         identities.Signer.from_seed(self.controller_signer()))

    def test_checkup_carries_trust_state_and_verifies_after_cutover(self):
        self.deploy(proposal())
        controller_seed, report_seed, _r, _a, _i = self.begin_cutover(NORTH, START + 1)
        controller = identities.Signer.from_seed(controller_seed)
        with self.control.transact(START + 2) as tx:
            request = checkup.request(tx, NORTH, KEYS[NORTH], "delivery", 120, controller)
        self.assertEqual(request["format"], 2)
        with self.nodes[NORTH].transact(START + 2) as tx:
            proof = checkup.respond(tx, request, KEYS[NORTH], report_seed)
        self.assertEqual(proof["format"], 2)
        with self.control.transact(START + 3) as tx:
            diagnosis = checkup.verify(tx, proof, KEYS[NORTH])
        self.assertEqual(diagnosis["gateway_trust_state"], "cutover")
        self.assertEqual(diagnosis["gateway_cutoff"], 1)

    def test_trust_progress_reports_three_operator_states(self):
        self.deploy(proposal())
        with self.control.transact(START) as tx:
            self.assertEqual(migration.progress(tx, NORTH)["trust_state"], "legacy")
        self.begin_cutover(NORTH, START + 1)
        with self.control.transact(START + 1) as tx:
            cutover = migration.progress(tx, NORTH)
        self.assertEqual(cutover["trust_state"], "cutover")
        self.assertIsNone(cutover["acknowledged_at"])
        packets = self.queued(START + 1)
        received = self.send(packets, START + 1,
                             controller=identities.Signer.from_seed(self.controller_signer()))
        with self.control.transact(START + 1) as tx:
            acknowledged = migration.progress(tx, NORTH)
        self.assertIsNotNone(acknowledged["acknowledged_at"])

    def test_bundle_signed_by_unknown_controller_is_rejected(self):
        self.deploy(proposal())
        controller_seed, report_seed, _request, accepted, _i = self.begin_cutover(NORTH, START + 1)
        # 用另一把控制端私钥重签同一份信任包正文，网关必须拒绝。
        intruder = identities.Signer.generate()
        body = accepted["bundle"]["payload"]
        forged = wire.send_v2(body, "controller", intruder,
                              identities.controller_key_id(intruder.public))
        with self.nodes[NORTH].transact(START + 2) as tx:
            # 该网关已安装信任，任何再安装都先报重复；换新网关库则验签失败。
            self.failure("trust_installed", trust.install, tx, accepted["bundle"],
                         intruder.public, KEYS[NORTH])
        fresh = Storage(self.root / "fresh.sqlite", "gateway")
        fresh.initialize()
        with fresh.transact(START + 2) as tx:
            delivery.enroll(tx, NORTH, KEYS[NORTH])
            # 无论先命中签名失败还是身份不匹配，外来控制端的信任包都必须被拒。
            with self.assertRaises(codec.Rejected) as raised:
                trust.install(tx, forged, intruder.public, KEYS[NORTH])
            self.assertIn(raised.exception.code, ("bad_signature", "unknown_signer", "controller_mismatch"))

    def test_duplicate_migration_request_and_reused_report_identity_are_rejected(self):
        self.deploy(proposal())
        controller = identities.Signer.from_seed(self.controller_signer())
        self.begin_cutover(NORTH, START + 1)
        report = identities.Signer.from_seed(self.report_signer())
        second = wire.send_v2({
            "kind": "trust_request", "gateway": NORTH, "cutoff_sequence": 5,
            "report_public": report.public.hex(),
            "report_key_id": identities.report_key_id(report.public, NORTH),
            "legacy_key_id": wire.key_id(KEYS[NORTH], NORTH), "requested_at": START + 2,
        }, "gateway", report, identities.report_key_id(report.public, NORTH))
        with self.control.transact(START + 2) as tx:
            self.failure("migration_exists", migration.accept_request, tx, second, controller)

    def test_cutoff_prevents_legacy_replay_from_consuming_new_sequence(self):
        self.deploy(proposal())
        self.sample(START + 10, [flow()])
        controller_seed, report_seed, _r, _a, _i = self.begin_cutover(NORTH, START + 11)
        controller = identities.Signer.from_seed(controller_seed)
        packets = self.queued(START + 11)
        # 正常收录全部队列。
        received = self.send(packets, START + 11, controller=controller)
        head_after = received["receipts"][-1]["sequence"]
        # 用旧密钥把 cutoff 内的真实报文改成新序号重放：超出 cutoff，被拒绝。
        old = next(p for p in packets if p["format"] == 1)
        replayed = wire.send({**old["payload"], "sequence": old["payload"]["sequence"] + 100},
                             "gateway", KEYS[NORTH])
        self.failure("legacy_cutoff_exceeded", self.send, [replayed], START + 12,
                     controller=controller)
        # 同一报文原样重送：返回原凭证，序号不增长。
        again = self.send([old], START + 12, controller=controller)
        self.assertTrue(again["receipts"][0]["replayed"])
        with self.control.transact(START + 12, writable=False) as tx:
            self.assertEqual(inventory.gateway_record(tx, NORTH)["stream_head"], head_after)


    def test_disconnected_campus_returns_with_real_pre_cutover_evidence(self):
        from campusguard.control import coverage, watch
        # 断网前网关已应用第一代策略并产生真实观测，但控制端尚未收录。
        self.freeze(proposal())
        self.plan()
        self.node_apply(self.packet())
        self.sample(START + 5, [flow()])
        self.heartbeat(START + 6)
        queued = self.queued(START + 6)
        self.assertEqual([p["payload"]["sequence"] for p in queued], [1, 2, 3])

        # 校区断网期间控制端完成转换登记（cutoff 冻结在 3），网关回来后安装信任包。
        controller_seed, report_seed, _req, accepted, installed = self.begin_cutover(NORTH, START + 100)
        self.assertEqual(accepted["cutoff_sequence"], 3)
        controller = identities.Signer.from_seed(controller_seed)

        # 回来后旧队列（1..3 v1）与 trust_ack（4 号 v2）整批交付。
        packets = self.queued(START + 100)
        received = self.send(packets, START + 101, controller=controller)
        self.assertEqual([r["sequence"] for r in received["receipts"]], [1, 2, 3, 4])
        self.confirm(received, START + 101)

        # 控制端能查清策略代际、收录连续性和对端确认。
        with self.control.transact(START + 102, writable=False) as tx:
            chain = watch.chain(tx, NORTH, 1)
            self.assertEqual(chain["delivery"]["state"], "applied")
            self.assertEqual(chain["receipt"]["sequence"], 1)  # 代际关联真实回执
            arrivals = coverage.arrival_progress(tx, NORTH, 0, None, 10)
            self.assertEqual(arrivals["through"], 4)
            self.assertEqual([r["sequence"] for r in arrivals["results"]], [1, 2, 3, 4])
            progress = migration.progress(tx, NORTH)
            self.assertEqual(progress["legacy_outstanding"], 0)
            self.assertIsNotNone(progress["acknowledged_at"])
        with self.nodes[NORTH].transact(START + 102, writable=False) as tx:
            self.assertEqual(delivery.appliance(tx)["acknowledged"], 4)
            self.assertEqual(trust.status(tx)["legacy_remaining"], 0)


    def test_inflated_cutoff_cannot_fabricate_history_and_blocks_retirement(self):
        self.deploy(proposal())
        controller = identities.Signer.from_seed(self.controller_signer())
        report = identities.Signer.from_seed(self.report_signer())
        # 网关只有 1 份报文，却虚报 cutoff=5。
        inflated = wire.send_v2({
            "kind": "trust_request", "gateway": NORTH, "cutoff_sequence": 5,
            "report_public": report.public.hex(),
            "report_key_id": identities.report_key_id(report.public, NORTH),
            "legacy_key_id": wire.key_id(KEYS[NORTH], NORTH), "requested_at": START + 1,
        }, "gateway", report, identities.report_key_id(report.public, NORTH))
        with self.control.transact(START + 1) as tx:
            accepted = migration.accept_request(tx, inflated, controller)
        self.assertEqual(accepted["cutoff_sequence"], 5)
        # 真实只有 1 号报文：补齐后控制端 stream_head 仍为 1，退役因缺口被阻塞。
        packets = self.queued(START + 1)
        with self.control.transact(START + 2) as tx:
            self.failure("legacy_queue_open", migration.retire, tx, NORTH)
        # 无法用伪造序号跨越缺口：2 号缺失时直接送 3 号会被拒。
        forged = wire.send_v2({
            "kind": "heartbeat", "gateway": NORTH, "sequence": 3, "at": START + 2,
            "generation": 0, "digest": None, "state": "healthy",
        }, "gateway", report, identities.report_key_id(report.public, NORTH))
        self.failure("sequence_gap", self.send, [forged], START + 2, controller=controller)


def releases_packet(tx, code, generation, key, controller=None):
    from campusguard.control import releases
    return releases.packet(tx, code, generation, key, controller)

def _dummy_manifest():
    return {
        "gateway": NORTH, "release": "forged", "generation": 9, "parent": 0,
        "created_at": START, "from": START, "until": START + 100,
        "segments": [], "rules": [],
    }
