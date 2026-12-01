CREATE TABLE IF NOT EXISTS clock (
    id INTEGER PRIMARY KEY CHECK(id=1),
    tick INTEGER NOT NULL
) STRICT;
INSERT OR IGNORE INTO clock VALUES (1, 0);

CREATE TABLE IF NOT EXISTS appliance (
    id INTEGER PRIMARY KEY CHECK(id=1),
    code TEXT NOT NULL,
    key_id TEXT NOT NULL,
    stream_head INTEGER NOT NULL DEFAULT 0,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    generation INTEGER NOT NULL DEFAULT 0,
    hold INTEGER NOT NULL DEFAULT 0 CHECK(hold IN (0,1))
) STRICT;

-- 转换后的新信任锚。未安装信任包时该表为空，网关处于 legacy 状态。
CREATE TABLE IF NOT EXISTS trust (
    id INTEGER PRIMARY KEY CHECK(id=1),
    state TEXT NOT NULL CHECK(state IN ('cutover','retired')),
    controller_public TEXT NOT NULL,
    controller_public_fingerprint TEXT NOT NULL,
    controller_key_id TEXT NOT NULL,
    report_public TEXT NOT NULL,
    report_public_fingerprint TEXT NOT NULL,
    report_key_id TEXT NOT NULL,
    legacy_key_id TEXT NOT NULL,
    cutoff_sequence INTEGER NOT NULL CHECK(cutoff_sequence >= 0),
    installed_at INTEGER NOT NULL,
    retired_at INTEGER,
    bundle_fingerprint TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS installed (
    generation INTEGER PRIMARY KEY,
    expected_parent INTEGER NOT NULL,
    body TEXT NOT NULL,
    digest TEXT NOT NULL,
    applied_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS refusal (
    generation INTEGER PRIMARY KEY,
    digest TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS outbox (
    sequence INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    tick INTEGER NOT NULL,
    envelope TEXT NOT NULL,
    fingerprint TEXT NOT NULL UNIQUE
) STRICT;
