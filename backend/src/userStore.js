function normalizeEmail(email) {
  return String(email || "").trim().toLowerCase();
}

function sanitizeUser(user) {
  if (!user) {
    return null;
  }

  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    status: user.status,
    createdAt: user.createdAt,
    lastLoginAt: user.lastLoginAt,
    passwordChangedAt: user.passwordChangedAt
  };
}

function sanitizeAdminUser(user) {
  return {
    ...sanitizeUser(user),
    failedLoginAttempts: user.failedLoginAttempts,
    lockedUntil: user.lockedUntil
  };
}

function sanitizeSession(session, currentSessionId) {
  return {
    id: session.id,
    createdAt: session.createdAt,
    expiresAt: session.expiresAt,
    lastUsedAt: session.lastUsedAt,
    lastRotatedAt: session.lastRotatedAt,
    ip: session.ip,
    userAgent: session.userAgent,
    isCurrent: session.id === currentSessionId
  };
}

function createAuditEntry({
  type,
  actorUserId = null,
  targetUserId = null,
  ip = "unknown",
  userAgent = "unknown",
  metadata = {}
}) {
  return {
    type,
    actorUserId,
    targetUserId,
    ip,
    userAgent: String(userAgent).slice(0, 300),
    metadata,
    createdAt: new Date()
  };
}

async function recordAudit(prismaClient, entry) {
  await prismaClient.auditLog.create({
    data: {
      type: entry.type,
      actorUserId: entry.actorUserId,
      targetUserId: entry.targetUserId,
      ip: entry.ip,
      userAgent: entry.userAgent,
      metadata: entry.metadata,
      createdAt: entry.createdAt
    }
  });
}

function serializeAuditEntry(entry) {
  return {
    id: entry.id,
    type: entry.type,
    createdAt: entry.createdAt,
    ip: entry.ip,
    userAgent: entry.userAgent,
    metadata: entry.metadata,
    actorUserId: entry.actorUserId,
    targetUserId: entry.targetUserId,
    actorName: entry.actorUser ? entry.actorUser.name : "System",
    targetName: entry.targetUser ? entry.targetUser.name : "Unknown"
  };
}

module.exports = {
  createAuditEntry,
  normalizeEmail,
  recordAudit,
  sanitizeAdminUser,
  sanitizeSession,
  sanitizeUser,
  serializeAuditEntry
};
