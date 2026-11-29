import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  ACTION,
  REASON,
  evaluateHandshake,
  eventAffectsSession,
} from '../src/validator.js';

const POOL = 'pool-1';
const SNI = 'api.example.internal';

function makeSession(overrides = {}) {
  return {
    sessionId: 'sid-1',
    ticket: 'ticket-1',
    sni: SNI,
    alpn: 'h2',
    certFingerprint: 'cert-old',
    backendInstance: 'backend-A',
    poolId: POOL,
    issuedAt: 0,
    expiresAt: 10_000,
    state: 'active',
    ...overrides,
  };
}

function makeHandshake(overrides = {}) {
  return {
    at: 1_000,
    poolId: POOL,
    sni: SNI,
    alpn: 'h2',
    certFingerprint: 'cert-old',
    backendInstance: 'backend-A',
    ticket: 'ticket-1',
    sessionId: 'sid-1',
    ...overrides,
  };
}

test('无缓存会话：完整握手并签新票，不构成错误复用', () => {
  const verdict = evaluateHandshake({ session: null, handshake: makeHandshake() });
  assert.equal(verdict.decision, 'FULL_HANDSHAKE');
  assert.equal(verdict.canResume, false);
  assert.equal(verdict.reason, REASON.NO_SESSION);
  assert.equal(verdict.errorReuse, false);
  assert.equal(verdict.shouldClose, false);
  assert.equal(verdict.action, ACTION.FULL_HANDSHAKE);
  assert.equal(verdict.recoveryAction, null);
});

test('有效票据可复用：优先按 ticket 恢复', () => {
  const verdict = evaluateHandshake({
    session: makeSession(),
    handshake: makeHandshake(),
  });
  assert.equal(verdict.decision, 'RESUME');
  assert.equal(verdict.canResume, true);
  assert.equal(verdict.reason, REASON.OK);
  assert.equal(verdict.errorReuse, false);
  assert.equal(verdict.action, ACTION.REUSE_TICKET);
});

test('仅出示 session ID 时按会话 ID 恢复', () => {
  const verdict = evaluateHandshake({
    session: makeSession(),
    handshake: makeHandshake({ ticket: undefined }),
  });
  assert.equal(verdict.decision, 'RESUME');
  assert.equal(verdict.action, ACTION.REUSE_SESSION_ID);
});

test('票据过期：拒绝、关闭连接并要求完整握手重签', () => {
  const verdict = evaluateHandshake({
    session: makeSession({ expiresAt: 500 }),
    handshake: makeHandshake({ at: 2_000 }),
  });
  assert.equal(verdict.decision, 'REJECT');
  assert.equal(verdict.reason, REASON.TICKET_EXPIRED);
  assert.deepEqual(verdict.violations, [REASON.TICKET_EXPIRED]);
  assert.equal(verdict.errorReuse, false);
  assert.equal(verdict.shouldClose, true);
  assert.equal(verdict.action, ACTION.CLOSE_CONNECTION);
  assert.equal(verdict.recoveryAction, 'full-handshake-and-reissue');
});

test('SNI 不同：跨 SNI 恢复被拒绝', () => {
  const verdict = evaluateHandshake({
    session: makeSession(),
    handshake: makeHandshake({ sni: 'other.example.internal' }),
  });
  assert.equal(verdict.decision, 'REJECT');
  assert.equal(verdict.reason, REASON.SNI_MISMATCH);
  assert.equal(verdict.shouldClose, true);
  assert.equal(verdict.errorReuse, false);
});

test('ALPN 不同：跨协议恢复被拒绝', () => {
  const verdict = evaluateHandshake({
    session: makeSession(),
    handshake: makeHandshake({ alpn: 'http/1.1' }),
  });
  assert.equal(verdict.reason, REASON.ALPN_MISMATCH);
  assert.equal(verdict.decision, 'REJECT');
});

test('证书轮换：旧票据标记为错误复用并关闭连接', () => {
  const verdict = evaluateHandshake({
    session: makeSession(),
    handshake: makeHandshake({ certFingerprint: 'cert-new' }),
  });
  assert.equal(verdict.decision, 'REJECT');
  assert.equal(verdict.reason, REASON.CERT_ROTATED);
  assert.equal(verdict.errorReuse, true);
  assert.equal(verdict.shouldClose, true);
  assert.equal(verdict.action, ACTION.CLOSE_CONNECTION);
  assert.equal(verdict.recoveryAction, 'full-handshake-and-reissue');
});

test('后端迁移：旧实例会话被拒绝并标记错误复用', () => {
  const verdict = evaluateHandshake({
    session: makeSession(),
    handshake: makeHandshake({ backendInstance: 'backend-B' }),
  });
  assert.equal(verdict.reason, REASON.BACKEND_MIGRATED);
  assert.equal(verdict.errorReuse, true);
  assert.equal(verdict.shouldClose, true);
});

test('旧会话晚恢复：切换事件后的恢复尝试被拒绝并记录匹配事件', () => {
  const session = makeSession();
  const switchEvent = {
    type: 'CERT_ROTATION',
    at: 500,
    poolId: POOL,
    sni: SNI,
    newCertFingerprint: 'cert-new',
  };
  const verdict = evaluateHandshake({
    session,
    handshake: makeHandshake({ certFingerprint: 'cert-new' }),
    switchEvents: [switchEvent],
  });
  assert.equal(verdict.decision, 'REJECT');
  assert.ok(verdict.violations.includes(REASON.LATE_RESUME_AFTER_SWITCH));
  assert.deepEqual(verdict.matchedSwitchEvents, [switchEvent]);
  assert.equal(verdict.errorReuse, true);
});

test('切换事件按池/SNI/时间维度过滤，不相关事件不影响会话', () => {
  const session = makeSession();
  assert.equal(
    eventAffectsSession({ type: 'CERT_ROTATION', at: 500, poolId: 'other-pool' }, session, 1_000),
    false,
  );
  assert.equal(
    eventAffectsSession({ type: 'CERT_ROTATION', at: 500, sni: 'other.example.internal' }, session, 1_000),
    false,
  );
  assert.equal(
    eventAffectsSession({ type: 'CERT_ROTATION', at: 2_000 }, session, 1_000),
    false,
  );
  assert.equal(
    eventAffectsSession({ type: 'CERT_ROTATION', at: 500 }, session, 1_000),
    true,
  );

  const verdict = evaluateHandshake({
    session,
    handshake: makeHandshake(),
    switchEvents: [{ type: 'CERT_ROTATION', at: 500, poolId: 'other-pool' }],
  });
  assert.equal(verdict.decision, 'RESUME');
});

test('多重违规同时记录，原因取首个，SNI 不同不算朴素错误复用', () => {
  const verdict = evaluateHandshake({
    session: makeSession({ expiresAt: 500 }),
    handshake: makeHandshake({
      at: 2_000,
      sni: 'other.example.internal',
      certFingerprint: 'cert-new',
      backendInstance: 'backend-B',
    }),
    switchEvents: [{ type: 'CERT_ROTATION', at: 800, poolId: POOL }],
  });
  assert.equal(verdict.decision, 'REJECT');
  assert.deepEqual(verdict.violations, [
    REASON.TICKET_EXPIRED,
    REASON.SNI_MISMATCH,
    REASON.CERT_ROTATED,
    REASON.BACKEND_MIGRATED,
    REASON.LATE_RESUME_AFTER_SWITCH,
  ]);
  assert.equal(verdict.reason, REASON.TICKET_EXPIRED);
  assert.equal(verdict.errorReuse, false);
});

test('已关闭会话：禁止恢复并关闭连接', () => {
  const verdict = evaluateHandshake({
    session: makeSession({ state: 'closed', closedReason: 'CERT_ROTATION' }),
    handshake: makeHandshake(),
  });
  assert.equal(verdict.reason, REASON.SESSION_CLOSED);
  assert.equal(verdict.decision, 'REJECT');
  assert.equal(verdict.errorReuse, true);
  assert.equal(verdict.shouldClose, true);
});

test('必填输入缺失时抛出明确错误', () => {
  assert.throws(() => evaluateHandshake({ handshake: {} }), /handshake.at 为必填项/);
  assert.throws(
    () => evaluateHandshake({ handshake: makeHandshake({ sni: '' }) }),
    /handshake.sni 为必填项/,
  );
  assert.throws(
    () => evaluateHandshake({ handshake: makeHandshake({ at: -1 }) }),
    /handshake.at 必须是非负数字/,
  );
});
