/**
 * 连接池 + TLS 会话缓存模拟器（纯内存数据结构，不打开 socket）。
 *
 * 负责：签发会话（session ID + ticket）、按票据/会话 ID 查询、
 * 记录证书切换/后端迁移事件、切换后关闭受影响连接、池迁移排空。
 */

import {
  ACTION,
  evaluateHandshake,
  eventAffectsSession,
} from './validator.js';

let sequence = 0;

function nextId(prefix) {
  sequence += 1;
  return `${prefix}-${String(sequence).padStart(4, '0')}`;
}

export class TlsSessionPoolSimulator {
  /**
   * @param {object} options
   * @param {number} [options.defaultTtlMs=3600000] 新票据默认有效期（毫秒）
   * @param {boolean} [options.naive=false] true 时模拟事故代理：忽略切换事件继续复用
   */
  constructor({ defaultTtlMs = 3_600_000, naive = false } = {}) {
    this.defaultTtlMs = defaultTtlMs;
    this.naive = naive;
    /** @type {Map<string, object>} key -> 会话对象 */
    this.sessions = new Map();
    /** @type {object[]} 证书切换 / 后端迁移事件 */
    this.switchEvents = [];
    /** @type {object[]} 每次握手的完整记录 */
    this.history = [];
  }

  _key({ poolId, sni, ticket = null, sessionId = null }) {
    return `${poolId}::${sni}::${ticket ?? sessionId ?? ''}`;
  }

  /**
   * 模拟服务端在完整握手后签发新会话（session ID + New Session Ticket）。
   */
  issueSession(handshake, { at = handshake.at, ttlMs = this.defaultTtlMs } = {}) {
    const sessionId = nextId('sid');
    const ticket = nextId('ticket');
    const session = {
      sessionId,
      ticket,
      sni: handshake.sni,
      alpn: handshake.alpn ?? null,
      certFingerprint: handshake.certFingerprint,
      backendInstance: handshake.backendInstance,
      poolId: handshake.poolId,
      issuedAt: at,
      expiresAt: at + ttlMs,
      state: 'active',
      resumeCount: 0,
      lastUsedAt: at,
      closedReason: null,
    };
    this.sessions.set(this._key({ poolId: session.poolId, sni: session.sni, ticket }), session);
    this.sessions.set(this._key({ poolId: session.poolId, sni: session.sni, sessionId }), session);
    return session;
  }

  /**
   * 按本次握手出示的 ticket 优先、其次 session ID 查询缓存会话。
   */
  findSession(handshake) {
    if (handshake.ticket) {
      const byTicket = this.sessions.get(
        this._key({ poolId: handshake.poolId, sni: handshake.sni, ticket: handshake.ticket }),
      );
      if (byTicket) return byTicket;
    }
    if (handshake.sessionId) {
      return this.sessions.get(
        this._key({ poolId: handshake.poolId, sni: handshake.sni, sessionId: handshake.sessionId }),
      ) ?? null;
    }
    return null;
  }

  /**
   * 记录切换事件并立即关闭受影响的连接/会话（正确代理的迁移动作）。
   * 返回被关闭的会话列表。
   */
  recordSwitch(event) {
    const normalized = { ...event };
    this.switchEvents.push(normalized);
    const closed = [];
    for (const session of this.sessions.values()) {
      if (session.state !== 'active') continue;
      if (!eventAffectsSession(normalized, session, normalized.at)) continue;
      session.state = 'closed';
      session.closedReason = event.type;
      closed.push(session);
    }
    return closed;
  }

  /**
   * 连接池迁移：关闭并清空目标池（默认全部池）的连接，排空旧会话缓存。
   */
  drainPool(poolId) {
    const drained = [];
    const seen = new Set();
    for (const [key, session] of this.sessions) {
      if (poolId && session.poolId !== poolId) continue;
      if (session.state === 'active') {
        session.state = 'closed';
        session.closedReason = 'POOL_DRAIN';
      }
      this.sessions.delete(key);
      if (!seen.has(session.sessionId)) {
        seen.add(session.sessionId);
        drained.push(session);
      }
    }
    return drained;
  }

  /**
   * 执行一次握手尝试，返回带连接池动作的完整结果。
   */
  handshake(handshake) {
    const session = this.findSession(handshake);
    const verdict = evaluateHandshake({
      session,
      handshake,
      switchEvents: this.switchEvents,
      now: handshake.at,
    });

    const result = {
      at: handshake.at,
      handshake,
      session,
      verdict,
      newSession: null,
    };

    if (this.naive && session && verdict.decision === 'REJECT' && verdict.errorReuse) {
      // 事故代理的错误路径：无视证书/后端切换，继续复用旧票据打到旧实例。
      session.resumeCount += 1;
      session.lastUsedAt = handshake.at;
      result.verdict = {
        ...verdict,
        decision: 'RESUME',
        canResume: true,
        resumed: true,
        reason: 'NAIVE_REUSE_AFTER_SWITCH',
        message: '朴素代理忽略切换事件，错误复用旧票据并连回旧实例',
        shouldClose: false,
        action: handshake.ticket ? ACTION.REUSE_TICKET : ACTION.REUSE_SESSION_ID,
        recoveryAction: null,
      };
    } else if (verdict.decision === 'RESUME') {
      session.resumeCount += 1;
      session.lastUsedAt = handshake.at;
    } else if (verdict.decision !== 'RESUME') {
      if (session) {
        session.state = 'closed';
        if (!session.closedReason) {
          session.closedReason = verdict.reason;
        }
      }
      // REJECT / 无会话：关闭旧连接后，与新证书/新实例完整握手并重新签发票据。
      result.newSession = this.issueSession(handshake);
    }

    this.history.push(result);
    return result;
  }

  /** 汇总：错误复用过的握手次数（含正确模式检测到的与朴素模式实际发生的）。 */
  errorReuseCount() {
    return this.history.filter((item) => item.verdict.errorReuse).length;
  }

  /** 汇总：被判定应关闭连接的握手次数。 */
  closedConnectionCount() {
    return this.history.filter((item) => item.verdict.shouldClose).length;
  }

  /** 输出可序列化快照，便于演示与断言。 */
  snapshot() {
    const uniqueSessions = [...new Set(this.sessions.values())];
    return {
      naive: this.naive,
      sessionCount: uniqueSessions.length,
      activeSessions: uniqueSessions.filter((s) => s.state === 'active').length,
      switchEvents: this.switchEvents,
      errorReuseCount: this.errorReuseCount(),
      closedConnectionCount: this.closedConnectionCount(),
      history: this.history,
    };
  }
}
