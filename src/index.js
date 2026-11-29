/**
 * 离线演示：用确定性时间线模拟证书切换前后的 TLS 会话恢复判定。
 * 运行：node src/index.js          人类可读报告
 *       node src/index.js --json   机器可读 JSON
 * 全程只操作内存对象，不建立真实 TLS 连接。
 */

import { evaluateHandshake, REASON } from './validator.js';
import { TlsSessionPoolSimulator } from './pool-simulator.js';

const POOL = 'pool-edge-1';
const SNI = 'api.example.internal';
const ALPN = 'h2';
const CERT_OLD = 'sha256:cert-old-aaaa';
const CERT_NEW = 'sha256:cert-new-bbbb';
const BACKEND_OLD = 'backend-A-10.0.0.1';
const BACKEND_NEW = 'backend-B-10.0.0.2';

function baseHandshake(overrides) {
  return {
    at: 0,
    poolId: POOL,
    sni: SNI,
    alpn: ALPN,
    certFingerprint: CERT_OLD,
    backendInstance: BACKEND_OLD,
    ...overrides,
  };
}

/** 正确代理的完整时间线。 */
function runCorrectTimeline() {
  const sim = new TlsSessionPoolSimulator();
  const steps = [];

  const cold = sim.handshake(baseHandshake({ at: 1_000 }));
  steps.push({ label: '冷启动：无缓存会话', result: cold });

  const firstSession = cold.newSession;
  const resumed = sim.handshake(
    baseHandshake({ at: 2_000, ticket: firstSession.ticket, sessionId: firstSession.sessionId }),
  );
  steps.push({ label: '票据重用：同一证书/实例再次连接', result: resumed });

  const rotated = sim.recordSwitch({
    type: 'CERT_ROTATION',
    at: 3_000,
    poolId: POOL,
    sni: SNI,
    oldCertFingerprint: CERT_OLD,
    newCertFingerprint: CERT_NEW,
  });
  steps.push({
    label: '事件：后端证书轮换，连接池关闭受影响连接',
    result: { closedBySwitch: rotated.map((s) => s.sessionId) },
  });

  const lateResume = sim.handshake(
    baseHandshake({
      at: 4_000,
      ticket: firstSession.ticket,
      certFingerprint: CERT_NEW,
    }),
  );
  steps.push({ label: '旧会话晚恢复：客户端仍出示旧票据', result: lateResume });

  const migrated = sim.recordSwitch({
    type: 'BACKEND_MIGRATION',
    at: 5_000,
    poolId: POOL,
    sni: SNI,
    oldBackendInstance: BACKEND_OLD,
    newBackendInstance: BACKEND_NEW,
  });
  steps.push({
    label: '事件：后端实例迁移，排空旧实例连接',
    result: { closedBySwitch: migrated.map((s) => s.sessionId) },
  });

  const postMigration = sim.handshake(
    baseHandshake({
      at: 6_000,
      ticket: lateResume.newSession.ticket,
      certFingerprint: CERT_NEW,
      backendInstance: BACKEND_NEW,
    }),
  );
  steps.push({ label: '迁移后复用旧票据：应拒绝并重新握手', result: postMigration });

  const drained = sim.drainPool(POOL);
  steps.push({
    label: '连接池迁移：排空整个连接池',
    result: { drained: drained.map((s) => s.sessionId) },
  });

  const afterDrain = sim.handshake(
    baseHandshake({
      at: 8_000,
      certFingerprint: CERT_NEW,
      backendInstance: BACKEND_NEW,
    }),
  );
  steps.push({ label: '池迁移后握手：缓存已清空，完整握手签新票', result: afterDrain });

  return { sim, steps };
}

/** 朴素代理对照：忽略切换事件，事故性地复用旧票据。 */
function runNaiveComparison() {
  const naive = new TlsSessionPoolSimulator({ naive: true });
  const cold = naive.handshake(baseHandshake({ at: 1_000 }));
  const session = cold.newSession;
  naive.recordSwitch({
    type: 'CERT_ROTATION',
    at: 3_000,
    poolId: POOL,
    sni: SNI,
    oldCertFingerprint: CERT_OLD,
    newCertFingerprint: CERT_NEW,
  });
  const bad = naive.handshake(
    baseHandshake({ at: 4_000, ticket: session.ticket, certFingerprint: CERT_NEW }),
  );
  return { cold, bad };
}

/** 直接验证纯函数层面的 SNI/ALPN 不一致与票据过期。 */
function runDirectChecks() {
  const session = {
    sessionId: 'sid-x',
    ticket: 'ticket-x',
    sni: SNI,
    alpn: ALPN,
    certFingerprint: CERT_OLD,
    backendInstance: BACKEND_OLD,
    poolId: POOL,
    issuedAt: 0,
    expiresAt: 10_000,
    state: 'active',
  };

  const sniMismatch = evaluateHandshake({
    session,
    handshake: baseHandshake({ at: 1_000, ticket: 'ticket-x', sni: 'other.example.internal' }),
  });
  const alpnMismatch = evaluateHandshake({
    session,
    handshake: baseHandshake({ at: 1_000, ticket: 'ticket-x', alpn: 'http/1.1' }),
  });
  const expired = evaluateHandshake({
    session: { ...session, expiresAt: 500 },
    handshake: baseHandshake({ at: 2_000, ticket: 'ticket-x' }),
  });

  return [
    { label: 'SNI 不同：禁止跨 SNI 恢复', verdict: sniMismatch, expect: REASON.SNI_MISMATCH },
    { label: 'ALPN 不同：禁止跨协议恢复', verdict: alpnMismatch, expect: REASON.ALPN_MISMATCH },
    { label: '票据过期：必须完整握手', verdict: expired, expect: REASON.TICKET_EXPIRED },
  ];
}

function verdictRow(item) {
  const verdict = item.result?.verdict;
  if (!verdict) return item;
  return {
    场景: item.label,
    判定: verdict.decision,
    原因: verdict.reason,
    错误复用: verdict.errorReuse,
    应关闭连接: verdict.shouldClose,
    动作: verdict.action,
    恢复动作: verdict.recoveryAction,
  };
}

function printHuman(report) {
  console.log('=== TLS 会话恢复离线验证（不建立真实 TLS 连接）===\n');
  console.log('--- 正确代理时间线 ---');
  for (const item of report.correctTimeline) {
    const row = verdictRow(item);
    if (!row.判定) {
      console.log(`· ${item.label} -> ${JSON.stringify(item.result)}`);
      continue;
    }
    console.log(
      `· ${row.场景}\n` +
        `  判定=${row.判定} 原因=${row.原因} 错误复用=${row.错误复用} ` +
        `应关闭=${row.应关闭连接} 动作=${row.动作} 恢复动作=${row.恢复动作}`,
    );
  }
  console.log('\n--- 纯函数边界检查 ---');
  for (const check of report.directChecks) {
    console.log(
      `· ${check.label} -> 判定=${check.verdict.decision} 原因=${check.verdict.reason} ` +
        `错误复用=${check.verdict.errorReuse} 动作=${check.verdict.action}`,
    );
  }
  console.log('\n--- 朴素代理对照（事故复现）---');
  const bad = report.naiveComparison.bad.verdict;
  console.log(
    `· 证书切换后复用旧票据 -> 判定=${bad.decision} 原因=${bad.reason} ` +
      `错误复用=${bad.errorReuse} 应关闭=${bad.shouldClose} 动作=${bad.action}`,
  );
  console.log('\n--- 汇总 ---');
  console.log(JSON.stringify(report.summary, null, 2));
}

function buildReport() {
  const { sim, steps } = runCorrectTimeline();
  const naiveComparison = runNaiveComparison();
  const directChecks = runDirectChecks();
  return {
    correctTimeline: steps,
    directChecks,
    naiveComparison,
    summary: {
      错误复用次数_正确代理检测到: sim.errorReuseCount(),
      应关闭连接次数: sim.closedConnectionCount(),
      朴素代理事故性复用次数: naiveComparison.bad.verdict.errorReuse ? 1 : 0,
      朴素代理最终判定: naiveComparison.bad.verdict.decision,
    },
  };
}

const report = buildReport();
if (process.argv.includes('--json')) {
  console.log(JSON.stringify(report, null, 2));
} else {
  printHuman(report);
}
