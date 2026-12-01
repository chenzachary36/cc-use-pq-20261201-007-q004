from __future__ import annotations

from pathlib import Path

from . import codec as c, exchange, identities as idn, wire
from .storage import Storage


def _signer(path: Path | None):
    return None if path is None else idn.read_signer(path)


def register(modes, identifier, generation, limit) -> None:
    mode = modes.add_parser("exchange", help="以受限文件交接策略、网关报文、收录凭证与信任材料")
    operations = mode.add_subparsers(dest="action", required=True)
    shapes = {
        "send-plan": ("向交换目录导出策略", "control", False, True),
        "take-plan": ("从交换目录收取策略", "gateway", True, False),
        "send-reports": ("导出尚未确认的网关报文", "gateway", False, True),
        "take-reports": ("收录网关报文并写出收录凭证", "control", True, True),
        "take-confirmation": ("收取签名凭证并确认本地队列", "gateway", True, False),
        "send-trust-request": ("网关导出签名身份转换请求", "gateway", False, True),
        "take-trust-request": ("控制端核验转换请求并签发信任包", "control", True, True),
        "take-trust-bundle": ("网关安装信任包并确认新信任", "gateway", True, False),
    }
    for action, (label, role, requires_input, requires_output) in shapes.items():
        command = operations.add_parser(action, help=label)
        command.add_argument("--db", type=Path, required=True)
        command.add_argument("--key", type=Path, required=True, help="该网关的旧共享密钥（仍用于身份核验）")
        if requires_input:
            command.add_argument("--input", type=Path, required=True)
        if requires_output:
            command.add_argument("--folder", type=Path, required=True)
        if action == "send-plan":
            command.add_argument("code", type=identifier)
            command.add_argument("generation", type=generation)
            command.add_argument("--signing-key", type=Path, help="控制端 Ed25519 签名私钥（转换后网关必需）")
        if action == "take-plan":
            command.add_argument("--refuse", action="store_true")
            command.add_argument("--report-key", type=Path, help="本网关 Ed25519 报送私钥（转换后必需）")
        if action == "send-reports":
            command.add_argument("--limit", type=limit, default=50)
        if action == "take-reports":
            command.add_argument("--signing-key", type=Path, help="控制端 Ed25519 签名私钥（转换后网关必需）")
        if action == "send-trust-request":
            command.add_argument("--report-key", type=Path, required=True, help="本网关新生成的 Ed25519 报送私钥")
        if action == "take-trust-request":
            command.add_argument("--signing-key", type=Path, required=True, help="控制端 Ed25519 签名私钥")
        if action == "take-trust-bundle":
            command.add_argument("--report-key", type=Path, required=True, help="本网关 Ed25519 报送私钥")
            command.add_argument("--controller-public", type=Path, required=True, help="控制端签名公钥文件")
        command.set_defaults(role=role)


def run(args, now: int):
    store = Storage(args.db, args.role)
    key = wire.read_key(args.key)
    action = args.action
    if action == "send-plan":
        return exchange.outbound_plan(store, args.folder, key, now, args.code, args.generation,
                                      _signer(args.signing_key))
    if action == "take-plan":
        return exchange.inbound_plan(store, args.input, key, now, refuse=args.refuse,
                                     report_key=_report_key(args))
    if action == "send-reports":
        return exchange.outbound_observations(store, args.folder, key, now, args.limit)
    if action == "take-reports":
        return exchange.inbound_observations(store, args.input, args.folder, key, now,
                                             _signer(args.signing_key))
    if action == "take-confirmation":
        return exchange.inbound_confirmation(store, args.input, key, now)
    if action == "send-trust-request":
        return exchange.outbound_trust_request(store, args.folder, key, _read_seed(args.report_key), now)
    if action == "take-trust-request":
        controller = idn.read_signer(args.signing_key)
        return exchange.inbound_trust_request(store, args.input, key, controller, args.folder, now)
    if action == "take-trust-bundle":
        return exchange.inbound_trust_bundle(
            store, args.input, key, idn.read_public(args.controller_public),
            _read_seed(args.report_key), now,
        )
    raise c.bad("未知的文件交接操作")


def _report_key(args):
    return _read_seed(args.report_key) if getattr(args, "report_key", None) else None


def _read_seed(path: Path) -> bytes:
    return idn.read_signer(path).seed
