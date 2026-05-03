require("dotenv").config();

const crypto = require("crypto");
const { hashPassword, validatePasswordStrength } = require("./auth");
const prisma = require("./db");
const {
  createAuditEntry,
  normalizeEmail,
  recordAudit,
  sanitizeUser
} = require("./userStore");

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

function readArgument(name) {
  const flag = `--${name}`;
  const index = process.argv.indexOf(flag);

  if (index === -1 || index === process.argv.length - 1) {
    return undefined;
  }

  return process.argv[index + 1];
}

async function seedAdmin() {
  const name = readArgument("name") || "Site Administrator";
  const email = normalizeEmail(readArgument("email"));
  const password = readArgument("password");

  if (!email || !password) {
    throw new Error(
      "Usage: npm run seed:admin -- --email admin@example.com --password \"Strong#Password123\" --name \"Site Admin\""
    );
  }

  const passwordErrors = validatePasswordStrength(password);

  if (passwordErrors.length > 0) {
    throw new Error(passwordErrors.join(" "));
  }

  const admin = await prisma.$transaction(async (tx) => {
    const now = new Date();
    const existingUser = await tx.user.findUnique({
      where: {
        email
      }
    });

    let user;

    if (existingUser) {
      user = await tx.user.update({
        where: {
          id: existingUser.id
        },
        data: {
          name: name.trim(),
          role: "admin",
          status: "active",
          passwordHash: hashPassword(password),
          failedLoginAttempts: 0,
          lockedUntil: null,
          authVersion: {
            increment: 1
          },
          passwordChangedAt: now
        }
      });

      await revokeSessionsForUser(tx, user.id, now);
    } else {
      user = await tx.user.create({
        data: {
          id: crypto.randomUUID(),
          name: name.trim(),
          email,
          passwordHash: hashPassword(password),
          role: "admin",
          status: "active",
          failedLoginAttempts: 0,
          lockedUntil: null,
          authVersion: 1,
          passwordChangedAt: now
        }
      });
    }

    await recordAudit(
      tx,
      createAuditEntry({
        type: "admin_seeded",
        actorUserId: user.id,
        targetUserId: user.id,
        ip: "cli",
        userAgent: "seed-script",
        metadata: { email: user.email }
      })
    );

    return sanitizeUser(user);
  });

  console.log(`Admin ready: ${admin.email}`);
}

seedAdmin()
  .catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
