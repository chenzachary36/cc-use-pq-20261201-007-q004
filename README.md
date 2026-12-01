# 实训网关策略与通讯证据

校区网安值班员按明确的实训网段、服务地址、DNS 主机名、TLS 证书公钥指纹和课期准备放行策略。每台网关有独立的策略代际和收录序号。控制端分开显示已安排、已应用、已拒绝和已关闭的策略。上传顺序有缺口时可在网关侧保留待交接材料，直到收到对端签发的收录证明。

工具在隔离环境中处理本地通讯元数据和已核验的证据。网关端提供参考裁决，实际部署由可信采集或执行组件传递来源地址、目的地址、端口、主机名、TLS 验证结果和公钥指纹。参考裁决不打开网络连接，也不替代真实网关的报文过滤和 TLS 校验。示例使用文档地址和虚构域名。

## 安装与验证

使用 Python 3.11 或以上版本和 SQLite 3.37 或以上版本。程序使用标准库。从项目根目录运行。

```sh
python3 -m campusguard --help
python3 -B -m unittest discover -s tests -v
python3 -m compileall -q campusguard
PYTHONPATH=. python3 -B tests/acceptance.py
```

最后一条在临时目录通过真实的控制端、网关端和文件交接命令完成一次策略发布，收录网关证据并检查发现的偏差。

## 现场运行

数据文件和交换目录须由操作系统权限保护。用 `new-key` 为各个网关生成独立密钥，密钥由两端分别安全保管，交换目录只放普通报文文件。HMAC 用于鉴别报文内容和通讯方向，报文仍需要存放于受限目录。网关和控制端是该密钥的信任范围。目录复核记录包含操作人的说明，直接调用本地命令的权限由操作系统控制。

```sh
mkdir -p local/keys local/exchange
python3 -m campusguard control --db local/control.sqlite init
python3 -m campusguard gateway --db local/north.sqlite init
python3 -m campusguard new-key local/keys/north-edge.secret
python3 -m campusguard new-key local/keys/south-edge.secret
python3 -m campusguard control --db local/control.sqlite catalog-import --keys local/keys --input fixtures/training.json
python3 -m campusguard gateway --db local/north.sqlite enroll north-edge --key local/keys/north-edge.secret
```

1. `control draft` 接受 `release`、`note`、`targets`、`from`、`until` 和 `grants`。许可含 `segment`、`endpoint`、`from` 和 `until`。时间为 UTC Unix 秒，含起点，到终点即失效。策略最长七天，空许可清单表示默认全部拒绝。目录中端点的地址、端口和指纹列表是明确允许集合。
2. `preview` 返回与当前确认策略相比增加、减少和变更的许可，`probe` 可用 `at` 和 `flow` 的数组比对具体通讯。每个网关先用 `review` 取得待复核摘要，再用 `approve` 导入 `release`、`gateway`、`approval_digest`、`reviewer` 和 `rationale`。父策略或目录发生变化时重新检查，不沿用过期复核。下发前可收回复核。
3. `schedule` 为已复核策略安排下发。如果指定多个网关，同一次排程整体成功或回退。每台网关同一时刻允许一项未确认交付。用 `exchange send-plan` 导出，用 `exchange take-plan` 收取。新代际在网关应用时立即接替父策略，尚未到新策略起点时会拒绝通讯。签收失败或超期拒绝不改变已应用代际。
4. 在网关用 `sample` 批量裁决带 `source`、`address`、`port`、`host`、`transport`、`tls_verified` 和 `pin` 的本地通讯元数据。实际执行组件可用 `record` 提供 `flow` 和 `actual` 对象。策略拒绝未知网段、非 TLS 通讯、未核验握手和证书指纹不符的会话。用 `hold` 暂停本地放行，下一次成功应用新代际后恢复。
5. 用 `exchange send-reports`、`take-reports`、`take-confirmation` 交付报文。报文按连续序号正常收录，相同签名报文重送得到相同的收录凭证。控制端如已收录但尚未写出回执文件，只需重新交付原转包。每个文件名绑定网关和序号范围，已有不同内容不覆盖。也可用 `gateway outbox`、`control upload`、`gateway confirm` 直接交接 JSON。
6. 接管人员可查 `delivery-chain`、`fleet`、`coverage`、`arrivals` 和 `triage`。正处置中的异常会按优先级显示。查到异常后可登记复核及关闭，关闭记录不清除网关策略差异。覆盖统计来自已确认策略和时间窗，通讯证据是否完整应另查收录进度。

## 存档与状态核对

`control backup --output <存档路径>` 生成一致性副本，`control --db <存档路径> inspect-archive` 验证引用、策略摘要和收录边界，已有文件不会被覆盖。控制端可用 `checkup-request` 请求网关给出独立的短时状态证明，网关用 `checkup-reply` 回传，控制端通过 `checkup-verify` 比较网关实际已见代际、本地已确认上传和收录流水。状态证明只提供诊断，不补造正常策略签收或通讯证据。存档用于调查和比对。

## 签发与报送身份分离转换

旧部署用每网关一把共享密钥同时承担两个方向的 HMAC。转换后两类权力由不同的 Ed25519 非对称签名身份承载（实现见 `identities.py`，仅依赖标准库并以 RFC 8032 测试向量核验）：

* 控制端持有一把签名私钥，仅用于签发策略、信任包和收录凭证；网关只保存其公钥。
* 每台网关持有自己的报送私钥，仅用于签名观测与回执；控制端只保存其公钥。
* 任一报送密钥泄露都不能产生被网关信任的控制端签发凭据，反之亦然。

转换按校区、按网关分批进行，每台网关经历三个可核对状态：

1. `legacy`：未安装信任包，沿用旧共享密钥的 v1 信封，照常工作。
2. `cutover`：网关已确认新信任。新报文一律 v2；同时为该网关冻结一个**可核验的旧报文收尾序号** `cutoff_sequence`，只接受该范围内尚未收录的真实 v1 旧报文。重送命中已收录指纹时返回原凭证，不占用新序号；超出范围的旧格式报文拒绝。已转换设备拒绝任何旧格式的新下发，迟到的旧认证材料不会让它退回旧信任。
3. `retired`：旧队列补齐、网关回送新信任确认后，由操作人显式关闭旧信任，此后一切 v1 报文都被拒绝。

```sh
python3 -m campusguard new-signer local/keys/controller.signer --public local/keys/controller.public
python3 -m campusguard new-signer local/keys/north-report.signer
# 网关侧导出转换请求（内含新报送公钥与本地旧报文收尾序号）
python3 -m campusguard exchange send-trust-request --db local/north.sqlite \
    --key local/keys/north-edge.secret --report-key local/keys/north-report.signer --folder local/exchange
# 控制端核验请求并签发信任包
python3 -m campusguard exchange take-trust-request --db local/control.sqlite \
    --key local/keys/north-edge.secret --signing-key local/keys/controller.signer \
    --input local/exchange/trust-request.*.json --folder local/exchange
# 网关安装信任包并回送 trust_ack
python3 -m campusguard exchange take-trust-bundle --db local/north.sqlite \
    --key local/keys/north-edge.secret --report-key local/keys/north-report.signer \
    --controller-public local/keys/controller.public --input local/exchange/trust-bundle.*.json
```

转换后的策略导出、报文收录和状态核对需要额外提供 `--signing-key`（控制端）或 `--report-key`（网关）。断网校区回来时，cutoff 范围内的旧 v1 报文可与新 v2 报文同批交付，控制端按序号连续收录。运维通过 `control trust-fleet`、`control trust-progress <网关>` 和网关 `trust-status` 区分三种状态及旧队列待补数量，用 `control trust-retire` 与网关 `trust-retire` 在收尾完成后退役旧信任。所有演练密钥与报文均可在本地用 `new-signer` 合成，不接触真实网络。
