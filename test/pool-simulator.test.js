import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

import { TlsSessionPoolSimulator } from '../src/pool-simulator.js';

const POOL = 'pool-edge-1';
const SNI = 'api.example.internal';

function baseHandshake(overrides = {}) {
  return {
    at: 1_000,
    poolId: POOL,
    sni: SNI,
    alpn: 'h2',
    certFingerprint: 'cert-old',
    backendInstance: 'backend-A',
    ...overrides,
  };
}

test('冷启动完整握手会签发带过期时间的新会话，票据可再次复用', () => {
  const sim = new TlsSessionPoolSimulator({ defaultTtlMs: 10_000 });
  const cold = sim.handshake(baseHandshake());
  assert.equal(cold.verdict.decision, 'FULL_HANDSHAKE');
  assert.ok(cold.newSession);
  assert.equal(cold.newSession.expiresAt, 11_000);

  const resumed = sim.handshake(
    baseHandshake({
      at: 2_000,
      ticket: cold.newSession.ticket,
      sessionId: cold.newSession.sessionId,
    }),
  );
  assert.equal(resumed.verdict.decision, 'RESUME');
  assert.equal(resumed.verdict.action, 'reuse-ticket');
  assert.equal(cold.newSession.resumeCount, 1);
});

test('证书切换：事件关闭受影响连接，旧票据晚恢复被拒绝并重新签票', () => {
  const sim = new TlsSessionPoolSimulator();
  const cold = sim.handshake(baseHandshake());
  const oldSession = cold.newSession;

  const closed = sim.recordSwitch({
    type: 'CERT_ROTATION',
    at: 3_000,
    poolId: POOL,
    sni: SNI,
    oldCertFingerprint: 'cert-old',
    newCertFingerprint: 'cert-new',
  });
  assert.deepEqual(closed.map((s) => s.sessionId), [oldSession.sessionId]);
  assert.equal(oldSession.state, 'closed');

  const late = sim.handshake(
    baseHandshake({ at: 4_000, ticket: oldSession.ticket, certFingerprint: 'cert-new' }),
  );
  assert.equal(late.verdict.decision, 'REJECT');
  assert.equal(late.verdict.errorReuse, true);
  assert.equal(late.verdict.shouldClose, true);
  assert.equal(late.verdict.action, 'close-connection');
  assert.equal(late.verdict.recoveryAction, 'full-handshake-and-reissue');
  assert.ok(late.newSession, '拒绝后应完整握手并签发新票据');
  assert.equal(late.newSession.certFingerprint, 'cert-new');
  assert.equal(sim.errorReuseCount(), 1);
  assert.equal(sim.closedConnectionCount(), 1);
});

test('后端迁移：旧实例连接被排空，迁移后旧票据必须重新握手', () => {
  const sim = new TlsSessionPoolSimulator();
  const cold = sim.handshake(baseHandshake());

  sim.recordSwitch({
    type: 'BACKEND_MIGRATION',
    at: 3_000,
    poolId: POOL,
    sni: SNI,
    oldBackendInstance: 'backend-A',
    newBackendInstance: 'backend-B',
  });

  const migrated = sim.handshake(
    baseHandshake({
      at: 4_000,
      ticket: cold.newSession.ticket,
      certFingerprint: 'cert-old',
      backendInstance: 'backend-B',
    }),
  );
  assert.equal(migrated.verdict.decision, 'REJECT');
  assert.equal(migrated.verdict.reason, 'SESSION_CLOSED');
  assert.ok(migrated.verdict.violations.includes('BACKEND_MIGRATED'));
  assert.ok(migrated.verdict.violations.includes('LATE_RESUME_AFTER_SWITCH'));
  assert.equal(migrated.verdict.errorReuse, true);
  assert.equal(migrated.newSession.backendInstance, 'backend-B');

  const healthy = sim.handshake(
    baseHandshake({
      at: 5_000,
      ticket: migrated.newSession.ticket,
      backendInstance: 'backend-B',
    }),
  );
  assert.equal(healthy.verdict.decision, 'RESUME');
});

test('连接池迁移：drainPool 清空缓存，后续握手走完整握手', () => {
  const sim = new TlsSessionPoolSimulator();
  const first = sim.handshake(baseHandshake());
  const second = sim.handshake(
    baseHandshake({ at: 2_000, ticket: first.newSession.ticket }),
  );
  assert.equal(second.verdict.decision, 'RESUME');

  const drained = sim.drainPool(POOL);
  assert.ok(drained.length >= 1);
  assert.equal(sim.snapshot().sessionCount, 0);

  const afterDrain = sim.handshake(
    baseHandshake({
      at: 8_000,
      certFingerprint: 'cert-new',
      backendInstance: 'backend-B',
    }),
  );
  assert.equal(afterDrain.verdict.decision, 'FULL_HANDSHAKE');
  assert.ok(afterDrain.newSession);
});

test('票据过期：过期票据被拒绝并签发新票据', () => {
  const sim = new TlsSessionPoolSimulator({ defaultTtlMs: 100 });
  const cold = sim.handshake(baseHandshake({ at: 1_000 }));
  const expired = sim.handshake(
    baseHandshake({ at: 5_000, ticket: cold.newSession.ticket }),
  );
  assert.equal(expired.verdict.decision, 'REJECT');
  assert.equal(expired.verdict.reason, 'TICKET_EXPIRED');
  assert.equal(expired.verdict.errorReuse, false);
  assert.ok(expired.newSession);
});

test('朴素代理模式：证书切换后仍错误复用旧票据，复现线上事故', () => {
  const correct = new TlsSessionPoolSimulator();
  const naive = new TlsSessionPoolSimulator({ naive: true });

  for (const sim of [correct, naive]) {
    sim.handshake(baseHandshake());
    sim.recordSwitch({
      type: 'CERT_ROTATION',
      at: 3_000,
      poolId: POOL,
      sni: SNI,
      newCertFingerprint: 'cert-new',
    });
  }

  const correctVerdict = correct.handshake(
    baseHandshake({
      at: 4_000,
      ticket: correct.history[0].newSession.ticket,
      certFingerprint: 'cert-new',
    }),
  ).verdict;
  const naiveVerdict = naive.handshake(
    baseHandshake({
      at: 4_000,
      ticket: naive.history[0].newSession.ticket,
      certFingerprint: 'cert-new',
    }),
  ).verdict;

  assert.equal(correctVerdict.decision, 'REJECT');
  assert.equal(correctVerdict.shouldClose, true);

  assert.equal(naiveVerdict.decision, 'RESUME');
  assert.equal(naiveVerdict.errorReuse, true);
  assert.equal(naiveVerdict.shouldClose, false);
  assert.equal(naiveVerdict.action, 'reuse-ticket');
  assert.equal(naiveVerdict.message.includes('错误复用'), true);
});

test('不同连接池的切换事件互不影响', () => {
  const sim = new TlsSessionPoolSimulator();
  const cold = sim.handshake(baseHandshake());
  sim.recordSwitch({
    type: 'CERT_ROTATION',
    at: 3_000,
    poolId: 'other-pool',
    sni: SNI,
    newCertFingerprint: 'cert-new',
  });
  const resumed = sim.handshake(
    baseHandshake({ at: 4_000, ticket: cold.newSession.ticket }),
  );
  assert.equal(resumed.verdict.decision, 'RESUME');
});

test('守护：源码与测试不得使用 node:tls / node:net / tls.connect 等真实网络能力', () => {
  const srcDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'src');
  const forbidden = [
    /from ['"]node:tls['"]/,
    /require\(['"]node:tls['"]\)/,
    /from ['"]node:net['"]/,
    /require\(['"]node:net['"]\)/,
    /from ['"]node:https['"]/,
    /tls\.connect\s*\(/,
    /net\.connect\s*\(/,
    /new\s+TLSSocket\s*\(/,
  ];
  const files = readdirSync(srcDir).filter((name) => name.endsWith('.js'));
  for (const file of files) {
    const content = readFileSync(path.join(srcDir, file), 'utf8');
    for (const pattern of forbidden) {
      assert.equal(
        pattern.test(content),
        false,
        `${file} 不允许出现真实网络调用：${pattern}`,
      );
    }
  }
});

test('守护：演示入口可离线运行且不产生真实连接（子进程快速退出）', () => {
  const entry = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'index.js');
  const output = execFileSync(process.execPath, [entry, '--json'], {
    encoding: 'utf8',
    timeout: 10_000,
  });
  const report = JSON.parse(output);
  assert.equal(report.summary['错误复用次数_正确代理检测到'], 2);
  assert.equal(report.summary['朴素代理事故性复用次数'], 1);
  assert.equal(report.summary['朴素代理最终判定'], 'RESUME');
  assert.equal(report.directChecks.length, 3);
  assert.ok(report.directChecks.every((item) => item.verdict.decision === 'REJECT'));
});
