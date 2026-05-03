require("dotenv").config();

const express = require("express");
const cookieParser = require("cookie-parser");
const helmet = require("helmet");
const path = require("path");
const crypto = require("crypto");
const rateLimit = require("express-rate-limit");
const {
  createAccessToken,
  generateRefreshToken,
  hashOpaqueToken,
  hashPassword,
  validatePasswordStrength,
  verifyPassword,
  verifyAccessToken
} = require("./auth");
const config = require("./config");
const prisma = require("./db");
const {
  createAuditEntry,
  normalizeEmail,
  recordAudit,
  sanitizeAdminUser,
  sanitizeSession,
  sanitizeUser,
  serializeAuditEntry
} = require("./userStore");

const app = express();
const PORT = Number(process.env.PORT) || 5000;
const frontendPath = config.frontendPath;

app.disable("x-powered-by");
app.set("trust proxy", config.trustProxy ? 1 : 0);

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'"],
        imgSrc: ["'self'", "data:"],
        connectSrc: ["'self'"],
        fontSrc: ["'self'"],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"]
      }
    }
  })
);
app.use(express.json({ limit: "10kb" }));
app.use(cookieParser());

app.use((request, response, next) => {
  if (request.path.startsWith("/api/")) {
    response.set("Cache-Control", "no-store");
  }

  next();
});

const generalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: config.generalLimiterMax,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: "Too many requests. Please slow down." }
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: config.authLimiterMax,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    message: "Too many authentication attempts. Please try again later."
  }
});

const adminLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: "Too many admin requests. Please slow down." }
});

app.use("/api", generalLimiter);
app.use(express.static(frontendPath, { index: false }));

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function assert(condition, status, message) {
  if (!condition) {
    throw new HttpError(status, message);
  }
}

function getClientMeta(request) {
  return {
    ip: request.ip || request.socket.remoteAddress || "unknown",
    userAgent: request.get("user-agent") || "unknown"
  };
}

function buildAccessToken(user) {
  return createAccessToken({
    userId: user.id,
    email: user.email,
    role: user.role,
    authVersion: user.authVersion
  });
}

function setRefreshCookie(response, token) {
  response.cookie(config.refreshCookieName, token, {
    httpOnly: true,
    sameSite: "strict",
    secure: config.secureCookies,
    maxAge: config.refreshTokenTtlMs,
    path: "/"
  });
}

function clearRefreshCookie(response) {
  response.clearCookie(config.refreshCookieName, {
    httpOnly: true,
    sameSite: "strict",
    secure: config.secureCookies,
    path: "/"
  });
}

function validateName(name) {
  return (
    typeof name === "string" &&
    name.trim().length >= 2 &&
    name.trim().length <= 80
  );
}

function validateEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email || ""));
}

function listPasswordErrors(password) {
  return validatePasswordStrength(password);
}

function currentRefreshToken(request) {
  return request.cookies[config.refreshCookieName] || "";
}

function isLocked(user) {
  return Boolean(
    user.lockedUntil && new Date(user.lockedUntil).getTime() > Date.now()
  );
}

async function revokeSessionsForUser(prismaClient, userId, revokedAt) {
  await prismaClient.session.updateMany({
    where: {
      userId,
      revokedAt: null
    },
    data: {
      revokedAt
    }
  });
}

async function countActiveAdmins(prismaClient) {
  return prismaClient.user.count({
    where: {
      role: "admin",
      status: "active"
    }
  });
}

async function issueRefreshSession(user, request, prismaClient = prisma) {
  const refreshToken = generateRefreshToken();
  const tokenHash = hashOpaqueToken(refreshToken);
  const { ip, userAgent } = getClientMeta(request);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + config.refreshTokenTtlMs);

  const activeSessions = await prismaClient.session.findMany({
    where: {
      userId: user.id,
      revokedAt: null,
      expiresAt: {
        gt: now
      }
    },
    orderBy: {
      createdAt: "asc"
    },
    select: {
      id: true
    }
  });

  const sessionsToRevoke =
    activeSessions.length >= config.maxActiveSessionsPerUser
      ? activeSessions
          .slice(0, activeSessions.length - config.maxActiveSessionsPerUser + 1)
          .map((session) => session.id)
      : [];

  if (sessionsToRevoke.length > 0) {
    await prismaClient.session.updateMany({
      where: {
        id: {
          in: sessionsToRevoke
        }
      },
      data: {
        revokedAt: now
      }
    });
  }

  const session = await prismaClient.session.create({
    data: {
      id: crypto.randomUUID(),
      userId: user.id,
      tokenHash,
      createdAt: now,
      expiresAt,
      lastUsedAt: now,
      lastRotatedAt: now,
      ip,
      userAgent
    }
  });

  return {
    accessToken: buildAccessToken(user),
    refreshToken,
    session
  };
}

async function requireAuth(request, response, next) {
  const authorization = request.get("authorization") || "";
  const [scheme, token] = authorization.split(" ");

  if (scheme !== "Bearer" || !token) {
    return response.status(401).json({ message: "Authentication required" });
  }

  try {
    const payload = verifyAccessToken(token);
    const user = await prisma.user.findUnique({
      where: {
        id: payload.userId
      }
    });

    if (!user || user.status !== "active" || user.authVersion !== payload.authVersion) {
      return response.status(401).json({ message: "Session is no longer valid" });
    }

    request.user = user;
    request.auth = payload;
    return next();
  } catch (error) {
    return response.status(401).json({ message: "Invalid or expired access token" });
  }
}

function requireAdmin(request, response, next) {
  if (request.user.role !== "admin") {
    return response.status(403).json({ message: "Admin access required" });
  }

  return next();
}

app.get("/api/health", async (request, response, next) => {
  try {
    await prisma.$queryRaw`SELECT 1`;
    response.json({
      status: "ok",
      database: "postgresql",
      orm: "prisma",
      adminPortal: true
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/register", authLimiter, async (request, response, next) => {
  const { name, email, password } = request.body || {};

  try {
    assert(name && email && password, 400, "Name, email, and password are required.");
    assert(validateName(name), 400, "Name must be between 2 and 80 characters.");
    assert(validateEmail(email), 400, "Enter a valid email address.");

    const passwordErrors = listPasswordErrors(password);
    assert(passwordErrors.length === 0, 400, passwordErrors.join(" "));

    const normalizedEmail = normalizeEmail(email);
    const result = await prisma.$transaction(async (tx) => {
      const existingUser = await tx.user.findUnique({
        where: {
          email: normalizedEmail
        },
        select: {
          id: true
        }
      });

      assert(!existingUser, 409, "An account with that email already exists.");

      const now = new Date();
      const user = await tx.user.create({
        data: {
          id: crypto.randomUUID(),
          name: name.trim(),
          email: normalizedEmail,
          passwordHash: hashPassword(password),
          role: "user",
          status: "active",
          authVersion: 1,
          passwordChangedAt: now
        }
      });

      await recordAudit(
        tx,
        createAuditEntry({
          type: "register_success",
          actorUserId: user.id,
          targetUserId: user.id,
          ...getClientMeta(request),
          metadata: { email: user.email }
        })
      );

      const sessionBundle = await issueRefreshSession(user, request, tx);

      return {
        user,
        accessToken: sessionBundle.accessToken,
        refreshToken: sessionBundle.refreshToken
      };
    });

    setRefreshCookie(response, result.refreshToken);
    response.status(201).json({
      message: "Account created successfully.",
      accessToken: result.accessToken,
      user: sanitizeUser(result.user)
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/login", authLimiter, async (request, response, next) => {
  const { email, password } = request.body || {};

  try {
    assert(email && password, 400, "Email and password are required.");
    assert(validateEmail(email), 400, "Enter a valid email address.");

    const normalizedEmail = normalizeEmail(email);
    const result = await prisma.$transaction(async (tx) => {
      const target = await tx.user.findUnique({
        where: {
          email: normalizedEmail
        }
      });
      const meta = getClientMeta(request);

      if (!target) {
        await recordAudit(
          tx,
          createAuditEntry({
            type: "login_failed",
            ...meta,
            metadata: {
              email: normalizedEmail,
              reason: "invalid_credentials"
            }
          })
        );

        return {
          ok: false,
          status: 401,
          message: "Invalid credentials."
        };
      }

      if (target.status !== "active") {
        await recordAudit(
          tx,
          createAuditEntry({
            type: "login_blocked",
            actorUserId: target.id,
            targetUserId: target.id,
            ...meta,
            metadata: { reason: "account_suspended" }
          })
        );

        return {
          ok: false,
          status: 403,
          message: "This account is suspended."
        };
      }

      if (isLocked(target)) {
        await recordAudit(
          tx,
          createAuditEntry({
            type: "login_blocked",
            actorUserId: target.id,
            targetUserId: target.id,
            ...meta,
            metadata: { reason: "account_locked" }
          })
        );

        return {
          ok: false,
          status: 423,
          message:
            "This account is temporarily locked due to repeated failed logins."
        };
      }

      if (!verifyPassword(password, target.passwordHash)) {
        const failedLoginAttempts = target.failedLoginAttempts + 1;
        const lockedUntil =
          failedLoginAttempts >= 5
            ? new Date(Date.now() + config.authLockoutMs)
            : target.lockedUntil;

        await tx.user.update({
          where: {
            id: target.id
          },
          data: {
            failedLoginAttempts,
            lockedUntil
          }
        });

        await recordAudit(
          tx,
          createAuditEntry({
            type: "login_failed",
            actorUserId: target.id,
            targetUserId: target.id,
            ...meta,
            metadata: {
              reason: "invalid_credentials",
              failedAttempts: failedLoginAttempts
            }
          })
        );

        return {
          ok: false,
          status: 401,
          message: "Invalid credentials."
        };
      }

      const user = await tx.user.update({
        where: {
          id: target.id
        },
        data: {
          failedLoginAttempts: 0,
          lockedUntil: null,
          lastLoginAt: new Date()
        }
      });

      await recordAudit(
        tx,
        createAuditEntry({
          type: "login_success",
          actorUserId: user.id,
          targetUserId: user.id,
          ...meta
        })
      );

      const sessionBundle = await issueRefreshSession(user, request, tx);

      return {
        ok: true,
        user,
        accessToken: sessionBundle.accessToken,
        refreshToken: sessionBundle.refreshToken
      };
    });

    if (!result.ok) {
      return response.status(result.status).json({ message: result.message });
    }

    setRefreshCookie(response, result.refreshToken);
    response.json({
      message: "Login successful.",
      accessToken: result.accessToken,
      user: sanitizeUser(result.user)
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/refresh", authLimiter, async (request, response, next) => {
  const refreshToken = currentRefreshToken(request);

  try {
    assert(refreshToken, 401, "No refresh session found.");

    const result = await prisma.$transaction(async (tx) => {
      const session = await tx.session.findUnique({
        where: {
          tokenHash: hashOpaqueToken(refreshToken)
        }
      });

      assert(session && !session.revokedAt, 401, "Refresh session is invalid.");
      assert(session.expiresAt.getTime() > Date.now(), 401, "Refresh session expired.");

      const user = await tx.user.findUnique({
        where: {
          id: session.userId
        }
      });

      assert(user && user.status === "active", 401, "User session is no longer active.");

      const nextRefreshToken = generateRefreshToken();
      const now = new Date();
      const updatedSession = await tx.session.update({
        where: {
          id: session.id
        },
        data: {
          tokenHash: hashOpaqueToken(nextRefreshToken),
          lastUsedAt: now,
          lastRotatedAt: now,
          expiresAt: new Date(now.getTime() + config.refreshTokenTtlMs),
          ip: getClientMeta(request).ip,
          userAgent: getClientMeta(request).userAgent
        }
      });

      await recordAudit(
        tx,
        createAuditEntry({
          type: "session_refreshed",
          actorUserId: user.id,
          targetUserId: user.id,
          ...getClientMeta(request),
          metadata: { sessionId: updatedSession.id }
        })
      );

      return {
        refreshToken: nextRefreshToken,
        accessToken: buildAccessToken(user),
        user
      };
    });

    setRefreshCookie(response, result.refreshToken);
    response.json({
      message: "Session refreshed.",
      accessToken: result.accessToken,
      user: sanitizeUser(result.user)
    });
  } catch (error) {
    clearRefreshCookie(response);
    next(error);
  }
});

app.post("/api/auth/logout", async (request, response, next) => {
  const refreshToken = currentRefreshToken(request);

  try {
    if (refreshToken) {
      await prisma.$transaction(async (tx) => {
        const session = await tx.session.findUnique({
          where: {
            tokenHash: hashOpaqueToken(refreshToken)
          }
        });

        if (!session || session.revokedAt) {
          return;
        }

        const revokedAt = new Date();
        await tx.session.update({
          where: {
            id: session.id
          },
          data: {
            revokedAt
          }
        });

        await recordAudit(
          tx,
          createAuditEntry({
            type: "logout",
            actorUserId: session.userId,
            targetUserId: session.userId,
            ...getClientMeta(request),
            metadata: { sessionId: session.id }
          })
        );
      });
    }

    clearRefreshCookie(response);
    response.json({ message: "Logged out successfully." });
  } catch (error) {
    next(error);
  }
});

app.get("/api/auth/me", requireAuth, async (request, response) => {
  response.json({ user: sanitizeUser(request.user) });
});

app.post("/api/auth/change-password", requireAuth, async (request, response, next) => {
  const { currentPassword, newPassword } = request.body || {};

  try {
    assert(
      currentPassword && newPassword,
      400,
      "Current password and new password are required."
    );

    const passwordErrors = listPasswordErrors(newPassword);
    assert(passwordErrors.length === 0, 400, passwordErrors.join(" "));
    assert(currentPassword !== newPassword, 400, "Choose a different new password.");

    const result = await prisma.$transaction(async (tx) => {
      const user = await tx.user.findUnique({
        where: {
          id: request.user.id
        }
      });

      assert(user, 404, "User not found.");
      assert(
        verifyPassword(currentPassword, user.passwordHash),
        401,
        "Current password is incorrect."
      );

      const now = new Date();
      const updatedUser = await tx.user.update({
        where: {
          id: user.id
        },
        data: {
          passwordHash: hashPassword(newPassword),
          passwordChangedAt: now,
          failedLoginAttempts: 0,
          lockedUntil: null,
          authVersion: {
            increment: 1
          }
        }
      });

      await revokeSessionsForUser(tx, user.id, now);
      await recordAudit(
        tx,
        createAuditEntry({
          type: "password_changed",
          actorUserId: user.id,
          targetUserId: user.id,
          ...getClientMeta(request)
        })
      );

      const sessionBundle = await issueRefreshSession(updatedUser, request, tx);

      return {
        user: updatedUser,
        accessToken: sessionBundle.accessToken,
        refreshToken: sessionBundle.refreshToken
      };
    });

    setRefreshCookie(response, result.refreshToken);
    response.json({
      message: "Password changed successfully.",
      accessToken: result.accessToken,
      user: sanitizeUser(result.user)
    });
  } catch (error) {
    next(error);
  }
});

app.get("/api/auth/sessions", requireAuth, async (request, response, next) => {
  try {
    const refreshToken = currentRefreshToken(request);
    const now = new Date();
    const currentSession = refreshToken
      ? await prisma.session.findUnique({
          where: {
            tokenHash: hashOpaqueToken(refreshToken)
          },
          select: {
            id: true
          }
        })
      : null;

    const sessions = await prisma.session.findMany({
      where: {
        userId: request.user.id,
        revokedAt: null,
        expiresAt: {
          gt: now
        }
      },
      orderBy: {
        lastUsedAt: "desc"
      }
    });

    response.json({
      sessions: sessions.map((session) =>
        sanitizeSession(session, currentSession ? currentSession.id : null)
      )
    });
  } catch (error) {
    next(error);
  }
});

app.delete(
  "/api/auth/sessions/:sessionId",
  requireAuth,
  async (request, response, next) => {
    try {
      const { sessionId } = request.params;
      const refreshToken = currentRefreshToken(request);
      const currentHash = refreshToken ? hashOpaqueToken(refreshToken) : null;
      let currentSessionRemoved = false;

      await prisma.$transaction(async (tx) => {
        const session = await tx.session.findFirst({
          where: {
            id: sessionId,
            userId: request.user.id
          }
        });

        assert(session, 404, "Session not found.");

        if (!session.revokedAt) {
          await tx.session.update({
            where: {
              id: session.id
            },
            data: {
              revokedAt: new Date()
            }
          });
        }

        currentSessionRemoved =
          Boolean(currentHash) && session.tokenHash === currentHash;

        await recordAudit(
          tx,
          createAuditEntry({
            type: "session_revoked",
            actorUserId: request.user.id,
            targetUserId: request.user.id,
            ...getClientMeta(request),
            metadata: { sessionId }
          })
        );
      });

      if (currentSessionRemoved) {
        clearRefreshCookie(response);
      }

      response.json({ message: "Session revoked." });
    } catch (error) {
      next(error);
    }
  }
);

app.get("/api/admin/overview", requireAuth, requireAdmin, adminLimiter, async (request, response, next) => {
  try {
    const now = new Date();
    const [
      totalUsers,
      activeUsers,
      adminUsers,
      suspendedUsers,
      lockedUsers,
      activeSessions
    ] = await prisma.$transaction([
      prisma.user.count(),
      prisma.user.count({
        where: {
          status: "active"
        }
      }),
      prisma.user.count({
        where: {
          role: "admin",
          status: "active"
        }
      }),
      prisma.user.count({
        where: {
          status: "suspended"
        }
      }),
      prisma.user.count({
        where: {
          status: "active",
          lockedUntil: {
            gt: now
          }
        }
      }),
      prisma.session.count({
        where: {
          revokedAt: null,
          expiresAt: {
            gt: now
          }
        }
      })
    ]);

    response.json({
      overview: {
        totalUsers,
        activeUsers,
        adminUsers,
        suspendedUsers,
        lockedUsers,
        activeSessions
      }
    });
  } catch (error) {
    next(error);
  }
});

app.get("/api/admin/users", requireAuth, requireAdmin, adminLimiter, async (request, response, next) => {
  try {
    const users = await prisma.user.findMany({
      orderBy: {
        createdAt: "desc"
      }
    });

    response.json({ users: users.map(sanitizeAdminUser) });
  } catch (error) {
    next(error);
  }
});

app.post(
  "/api/admin/users/:userId/role",
  requireAuth,
  requireAdmin,
  adminLimiter,
  async (request, response, next) => {
    const { role } = request.body || {};

    try {
      assert(role === "user" || role === "admin", 400, "Role must be user or admin.");

      const updatedUser = await prisma.$transaction(async (tx) => {
        const target = await tx.user.findUnique({
          where: {
            id: request.params.userId
          }
        });

        assert(target, 404, "User not found.");

        if (target.role === "admin" && role !== "admin") {
          const activeAdmins = await countActiveAdmins(tx);
          assert(activeAdmins > 1, 400, "At least one active admin is required.");
        }

        const user = await tx.user.update({
          where: {
            id: target.id
          },
          data: {
            role
          }
        });

        await recordAudit(
          tx,
          createAuditEntry({
            type: "admin_role_changed",
            actorUserId: request.user.id,
            targetUserId: target.id,
            ...getClientMeta(request),
            metadata: { role }
          })
        );

        return user;
      });

      response.json({
        message: "User role updated.",
        user: sanitizeAdminUser(updatedUser)
      });
    } catch (error) {
      next(error);
    }
  }
);

app.post(
  "/api/admin/users/:userId/status",
  requireAuth,
  requireAdmin,
  adminLimiter,
  async (request, response, next) => {
    const { status } = request.body || {};

    try {
      assert(
        status === "active" || status === "suspended",
        400,
        "Status must be active or suspended."
      );

      const updatedUser = await prisma.$transaction(async (tx) => {
        const target = await tx.user.findUnique({
          where: {
            id: request.params.userId
          }
        });

        assert(target, 404, "User not found.");
        assert(
          !(target.id === request.user.id && status === "suspended"),
          400,
          "You cannot suspend your own account."
        );

        if (target.role === "admin" && status !== "active") {
          const activeAdmins = await countActiveAdmins(tx);
          assert(activeAdmins > 1, 400, "At least one active admin is required.");
        }

        const updateData = {
          status
        };

        if (status === "suspended") {
          updateData.authVersion = {
            increment: 1
          };
        }

        const user = await tx.user.update({
          where: {
            id: target.id
          },
          data: updateData
        });

        if (status === "suspended") {
          await revokeSessionsForUser(tx, target.id, new Date());
        }

        await recordAudit(
          tx,
          createAuditEntry({
            type: "admin_status_changed",
            actorUserId: request.user.id,
            targetUserId: target.id,
            ...getClientMeta(request),
            metadata: { status }
          })
        );

        return user;
      });

      response.json({
        message: "User status updated.",
        user: sanitizeAdminUser(updatedUser)
      });
    } catch (error) {
      next(error);
    }
  }
);

app.post(
  "/api/admin/users/:userId/unlock",
  requireAuth,
  requireAdmin,
  adminLimiter,
  async (request, response, next) => {
    try {
      const updatedUser = await prisma.$transaction(async (tx) => {
        const target = await tx.user.findUnique({
          where: {
            id: request.params.userId
          }
        });

        assert(target, 404, "User not found.");

        const user = await tx.user.update({
          where: {
            id: target.id
          },
          data: {
            failedLoginAttempts: 0,
            lockedUntil: null
          }
        });

        await recordAudit(
          tx,
          createAuditEntry({
            type: "admin_unlock",
            actorUserId: request.user.id,
            targetUserId: target.id,
            ...getClientMeta(request)
          })
        );

        return user;
      });

      response.json({
        message: "Account lock cleared.",
        user: sanitizeAdminUser(updatedUser)
      });
    } catch (error) {
      next(error);
    }
  }
);

app.get("/api/admin/audit", requireAuth, requireAdmin, adminLimiter, async (request, response, next) => {
  try {
    const requestedLimit = Number.parseInt(request.query.limit, 10);
    const limit = Number.isFinite(requestedLimit)
      ? Math.min(Math.max(requestedLimit, 1), 200)
      : 40;

    const audit = await prisma.auditLog.findMany({
      take: limit,
      orderBy: {
        createdAt: "desc"
      },
      include: {
        actorUser: {
          select: {
            name: true
          }
        },
        targetUser: {
          select: {
            name: true
          }
        }
      }
    });

    response.json({
      audit: audit.map(serializeAuditEntry)
    });
  } catch (error) {
    next(error);
  }
});

app.use("/api", (request, response) => {
  response.status(404).json({ message: "API route not found." });
});

app.get("*", (request, response) => {
  response.sendFile(path.join(frontendPath, "index.html"));
});

app.use((error, request, response, next) => {
  if (error instanceof HttpError) {
    return response.status(error.status).json({ message: error.message });
  }

  console.error(error);
  return response.status(500).json({ message: "Internal server error." });
});

async function start() {
  try {
    await prisma.$connect();
    app.listen(PORT, () => {
      console.log(`Server running on http://localhost:${PORT}`);
    });
  } catch (error) {
    console.error("Failed to start server:", error);
    process.exit(1);
  }
}

start();
