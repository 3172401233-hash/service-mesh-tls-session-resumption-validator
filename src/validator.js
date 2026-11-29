/**
 * TLS 会话恢复离线判定核心（纯函数，不发起任何真实 TLS/网络连接）。
 *
 * 输入：一次握手尝试（客户端出示的 session ID / ticket、SNI、ALPN、
 * 当前后端证书指纹、后端实例、所属连接池）+ 本地缓存会话 + 切换事件流。
 * 输出：能否复用、错误复用标记、是否应关闭连接、恢复/恢复失败后的动作。
 */

export const REASON = Object.freeze({
  OK: 'OK',
  NO_SESSION: 'NO_SESSION',
  SESSION_CLOSED: 'SESSION_CLOSED',
  TICKET_EXPIRED: 'TICKET_EXPIRED',
  SNI_MISMATCH: 'SNI_MISMATCH',
  ALPN_MISMATCH: 'ALPN_MISMATCH',
  CERT_ROTATED: 'CERT_ROTATED',
  BACKEND_MIGRATED: 'BACKEND_MIGRATED',
  LATE_RESUME_AFTER_SWITCH: 'LATE_RESUME_AFTER_SWITCH',
});

export const ACTION = Object.freeze({
  REUSE_TICKET: 'reuse-ticket',
  REUSE_SESSION_ID: 'reuse-session-id',
  CLOSE_CONNECTION: 'close-connection',
  FULL_HANDSHAKE: 'full-handshake',
});

export const RECOVERY_ACTION = 'full-handshake-and-reissue';

const REASON_MESSAGE = Object.freeze({
  [REASON.OK]: '会话有效，允许恢复',
  [REASON.NO_SESSION]: '本地无缓存会话，执行完整握手并签发新票据',
  [REASON.SESSION_CLOSED]: '会话已被连接池关闭（切换事件后失效），禁止恢复',
  [REASON.TICKET_EXPIRED]: 'TLS 会话票据已过期，必须重新完整握手',
  [REASON.SNI_MISMATCH]: '握手 SNI 与原始会话绑定的 SNI 不一致',
  [REASON.ALPN_MISMATCH]: '握手 ALPN 与原始会话协商的 ALPN 不一致',
  [REASON.CERT_ROTATED]: '后端证书已轮换，旧票据绑定的是旧证书',
  [REASON.BACKEND_MIGRATED]: '后端实例已迁移，旧会话属于旧实例',
  [REASON.LATE_RESUME_AFTER_SWITCH]: '切换事件之后才尝试恢复旧会话（旧会话晚恢复）',
});

const REQUIRED_HANDSHAKE_FIELDS = ['at', 'poolId', 'sni', 'certFingerprint', 'backendInstance'];

/**
 * 判断切换事件是否影响某个会话：
 * 事件发生在会话签发之后、当前握手之前（含），且 poolId / SNI 维度匹配
 * （事件未指定维度时视为全局生效）。
 */
export function eventAffectsSession(event, session, now) {
  if (event.at > now || event.at <= session.issuedAt) return false;
  if (event.poolId && event.poolId !== session.poolId) return false;
  if (event.sni && event.sni !== session.sni) return false;
  return true;
}

function assertHandshake(handshake) {
  if (!handshake || typeof handshake !== 'object') {
    throw new TypeError('handshake 必须是对象');
  }
  for (const field of REQUIRED_HANDSHAKE_FIELDS) {
    if (handshake[field] === undefined || handshake[field] === null || handshake[field] === '') {
      throw new TypeError(`handshake.${field} 为必填项`);
    }
  }
  if (!Number.isFinite(handshake.at) || handshake.at < 0) {
    throw new TypeError('handshake.at 必须是非负数字（模拟时间戳，毫秒）');
  }
}

function buildVerdict({ decision, reason, violations = [], errorReuse = false, shouldClose = false, action, recoveryAction = null, matchedEvents = [] }) {
  return {
    decision,
    canResume: decision === 'RESUME',
    resumed: decision === 'RESUME',
    reason,
    message: REASON_MESSAGE[reason],
    violations,
    errorReuse,
    shouldClose,
    action,
    recoveryAction,
    matchedSwitchEvents: matchedEvents,
  };
}

/**
 * 判定一次握手能否恢复 TLS 会话。
 *
 * @param {object} args
 * @param {object|null} args.session     连接池中查到的缓存会话，无则 null
 * @param {object} args.handshake        本次握手输入
 * @param {Array}  args.switchEvents     已发生的证书切换/后端迁移事件
 * @param {number} [args.now]            当前时间，默认取 handshake.at
 * @returns {object} 判定结果（见 README 输出字段说明）
 */
export function evaluateHandshake({ session = null, handshake, switchEvents = [], now } = {}) {
  assertHandshake(handshake);
  const currentAt = now ?? handshake.at;
  const events = Array.isArray(switchEvents) ? switchEvents : [];

  if (!session) {
    return buildVerdict({
      decision: 'FULL_HANDSHAKE',
      reason: REASON.NO_SESSION,
      action: ACTION.FULL_HANDSHAKE,
    });
  }

  const violations = [];

  if (session.state === 'closed') {
    violations.push(REASON.SESSION_CLOSED);
  }
  if (currentAt > session.expiresAt) {
    violations.push(REASON.TICKET_EXPIRED);
  }
  if (handshake.sni !== session.sni) {
    violations.push(REASON.SNI_MISMATCH);
  }
  if (handshake.alpn !== undefined && handshake.alpn !== null && handshake.alpn !== session.alpn) {
    violations.push(REASON.ALPN_MISMATCH);
  }
  if (handshake.certFingerprint !== session.certFingerprint) {
    violations.push(REASON.CERT_ROTATED);
  }
  if (handshake.backendInstance !== session.backendInstance) {
    violations.push(REASON.BACKEND_MIGRATED);
  }

  const matchedEvents = events.filter((event) => eventAffectsSession(event, session, currentAt));
  if (matchedEvents.length > 0) {
    violations.push(REASON.LATE_RESUME_AFTER_SWITCH);
  }

  if (violations.length === 0) {
    const useTicket = Boolean(handshake.ticket) && handshake.ticket === session.ticket;
    return buildVerdict({
      decision: 'RESUME',
      reason: REASON.OK,
      action: useTicket ? ACTION.REUSE_TICKET : ACTION.REUSE_SESSION_ID,
    });
  }

  // “朴素代理”只检查会话存在、票据未过期、SNI/ALPN 一致，
  // 忽略证书轮换、后端迁移、切换事件与连接池关闭状态——这正是线上事故的根因。
  const naiveWouldReuse =
    currentAt <= session.expiresAt &&
    handshake.sni === session.sni &&
    (handshake.alpn === undefined || handshake.alpn === null || handshake.alpn === session.alpn);

  return buildVerdict({
    decision: 'REJECT',
    reason: violations[0],
    violations,
    errorReuse: naiveWouldReuse,
    shouldClose: true,
    action: ACTION.CLOSE_CONNECTION,
    recoveryAction: RECOVERY_ACTION,
    matchedEvents,
  });
}
