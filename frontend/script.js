const tabButtons = document.querySelectorAll(".tab-button");
const loginForm = document.getElementById("loginForm");
const registerForm = document.getElementById("registerForm");
const statusMessage = document.getElementById("statusMessage");
const authCard = document.getElementById("authCard");
const appShell = document.getElementById("appShell");
const adminShell = document.getElementById("adminShell");
const logoutButton = document.getElementById("logoutButton");
const passwordForm = document.getElementById("passwordForm");
const sessionList = document.getElementById("sessionList");
const overviewGrid = document.getElementById("overviewGrid");
const userTableBody = document.getElementById("userTableBody");
const auditList = document.getElementById("auditList");

const state = {
  accessToken: null,
  user: null
};

function setStatus(message, tone = "neutral") {
  statusMessage.textContent = message;
  statusMessage.classList.remove("is-error", "is-success");

  if (tone === "error") {
    statusMessage.classList.add("is-error");
  }

  if (tone === "success") {
    statusMessage.classList.add("is-success");
  }
}

function setActiveTab(tabName) {
  tabButtons.forEach((button) => {
    button.classList.toggle("active", button.dataset.tab === tabName);
  });

  loginForm.classList.toggle("active", tabName === "login");
  registerForm.classList.toggle("active", tabName === "register");
}

function showAuth(tabName = "login") {
  authCard.classList.remove("hidden");
  appShell.classList.add("hidden");
  adminShell.classList.add("hidden");
  setActiveTab(tabName);
}

function showApp(user) {
  authCard.classList.add("hidden");
  appShell.classList.remove("hidden");
  document.getElementById("welcomeName").textContent = `Welcome, ${user.name}`;
  document.getElementById("roleBadge").textContent = user.role;
  document.getElementById("statusBadge").textContent = user.status;
  document.getElementById("profileEmail").textContent = user.email;
  document.getElementById("profileId").textContent = user.id;
  document.getElementById("profileCreatedAt").textContent = new Date(
    user.createdAt
  ).toLocaleString();
  document.getElementById("profileLastLogin").textContent = user.lastLoginAt
    ? new Date(user.lastLoginAt).toLocaleString()
    : "No successful login recorded yet";
}

async function requestJson(url, options = {}) {
  const response = await fetch(url, {
    credentials: "same-origin",
    headers: {
      Accept: "application/json",
      ...(options.headers || {})
    },
    ...options
  });

  const contentType = response.headers.get("content-type") || "";
  let payload = {};

  if (contentType.includes("application/json")) {
    payload = await response.json().catch(() => ({}));
  } else if (response.status !== 204) {
    const text = await response.text();
    payload = { message: text };
  }

  if (!response.ok) {
    const error = new Error(payload.message || "Something went wrong");
    error.status = response.status;
    throw error;
  }

  return payload;
}

async function refreshSession() {
  const payload = await requestJson("/api/auth/refresh", {
    method: "POST"
  });

  state.accessToken = payload.accessToken;
  state.user = payload.user;
  return payload.user;
}

async function authorizedJson(url, options = {}, retry = true) {
  try {
    if (!state.accessToken) {
      await refreshSession();
    }

    return await requestJson(url, {
      ...options,
      headers: {
        ...(options.headers || {}),
        Authorization: `Bearer ${state.accessToken}`,
        ...(options.body ? { "Content-Type": "application/json" } : {})
      }
    });
  } catch (error) {
    if (
      retry &&
      (error.status === 401 ||
        /Session is no longer valid|Invalid or expired access token|No refresh session found|Refresh session/.test(
          error.message
        ))
    ) {
      try {
        await refreshSession();
        return authorizedJson(url, options, false);
      } catch (refreshError) {
        state.accessToken = null;
        state.user = null;
        showAuth("login");
        throw refreshError;
      }
    }

    throw error;
  }
}

function createElement(tagName, className, text) {
  const element = document.createElement(tagName);

  if (className) {
    element.className = className;
  }

  if (typeof text === "string") {
    element.textContent = text;
  }

  return element;
}

function clearChildren(element) {
  while (element.firstChild) {
    element.removeChild(element.firstChild);
  }
}

function renderSessions(sessions) {
  clearChildren(sessionList);

  if (!sessions.length) {
    sessionList.appendChild(
      createElement("p", "empty-state", "No active sessions found.")
    );
    return;
  }

  sessions.forEach((session) => {
    const card = createElement("article", "session-item");
    const title = createElement(
      "strong",
      "",
      session.isCurrent ? "Current device" : "Signed-in device"
    );
    const meta = createElement("div", "session-meta");
    const actions = createElement("div", "session-actions");
    const revokeButton = createElement("button", "danger-button", "Revoke");

    meta.appendChild(createElement("span", "", `IP: ${session.ip}`));
    meta.appendChild(
      createElement(
        "span",
        "",
        `Last used: ${new Date(session.lastUsedAt).toLocaleString()}`
      )
    );
    meta.appendChild(
      createElement(
        "span",
        "",
        `Expires: ${new Date(session.expiresAt).toLocaleString()}`
      )
    );

    const agent = createElement("p", "empty-state", session.userAgent);
    revokeButton.type = "button";
    revokeButton.dataset.sessionId = session.id;
    revokeButton.dataset.action = "revoke-session";

    actions.appendChild(revokeButton);
    card.appendChild(title);
    card.appendChild(agent);
    card.appendChild(meta);
    card.appendChild(actions);
    sessionList.appendChild(card);
  });
}

function renderOverview(overview) {
  clearChildren(overviewGrid);

  const items = [
    ["Users", overview.totalUsers],
    ["Active", overview.activeUsers],
    ["Admins", overview.adminUsers],
    ["Suspended", overview.suspendedUsers],
    ["Locked", overview.lockedUsers]
  ];

  items.forEach(([label, value]) => {
    const card = createElement("article", "metric-card");
    card.appendChild(createElement("span", "", label));
    card.appendChild(createElement("strong", "", String(value)));
    overviewGrid.appendChild(card);
  });
}

function renderAdminUsers(users) {
  clearChildren(userTableBody);

  if (!users.length) {
    const row = document.createElement("tr");
    const cell = createElement("td", "empty-state", "No users available.");
    cell.colSpan = 5;
    row.appendChild(cell);
    userTableBody.appendChild(row);
    return;
  }

  users.forEach((user) => {
    const row = document.createElement("tr");
    const nameCell = document.createElement("td");
    const roleCell = document.createElement("td");
    const statusCell = document.createElement("td");
    const securityCell = document.createElement("td");
    const actionsCell = document.createElement("td");
    const actionRow = createElement("div", "row-actions");

    nameCell.appendChild(createElement("strong", "", user.name));
    nameCell.appendChild(createElement("p", "empty-state", user.email));

    roleCell.appendChild(createElement("span", "mini-badge", user.role));
    statusCell.appendChild(createElement("span", "mini-badge", user.status));
    securityCell.appendChild(
      createElement(
        "p",
        "empty-state",
        user.lockedUntil
          ? `Locked until ${new Date(user.lockedUntil).toLocaleString()}`
          : `Failed attempts: ${user.failedLoginAttempts}`
      )
    );

    const roleButton = createElement(
      "button",
      "secondary-button",
      user.role === "admin" ? "Make user" : "Make admin"
    );
    roleButton.type = "button";
    roleButton.dataset.action = "toggle-role";
    roleButton.dataset.userId = user.id;
    roleButton.dataset.nextRole = user.role === "admin" ? "user" : "admin";

    const statusButton = createElement(
      "button",
      user.status === "active" ? "danger-button" : "secondary-button",
      user.status === "active" ? "Suspend" : "Activate"
    );
    statusButton.type = "button";
    statusButton.dataset.action = "toggle-status";
    statusButton.dataset.userId = user.id;
    statusButton.dataset.nextStatus =
      user.status === "active" ? "suspended" : "active";

    actionRow.appendChild(roleButton);
    actionRow.appendChild(statusButton);

    if (user.lockedUntil) {
      const unlockButton = createElement("button", "secondary-button", "Unlock");
      unlockButton.type = "button";
      unlockButton.dataset.action = "unlock-user";
      unlockButton.dataset.userId = user.id;
      actionRow.appendChild(unlockButton);
    }

    actionsCell.appendChild(actionRow);
    row.appendChild(nameCell);
    row.appendChild(roleCell);
    row.appendChild(statusCell);
    row.appendChild(securityCell);
    row.appendChild(actionsCell);
    userTableBody.appendChild(row);
  });
}

function renderAudit(auditEntries) {
  clearChildren(auditList);

  if (!auditEntries.length) {
    auditList.appendChild(
      createElement("p", "empty-state", "No audit events yet.")
    );
    return;
  }

  auditEntries.forEach((entry) => {
    const item = createElement("article", "audit-item");
    const title = createElement(
      "strong",
      "",
      `${entry.type.replaceAll("_", " ")}`
    );
    const summary = createElement(
      "p",
      "empty-state",
      `${entry.actorName} -> ${entry.targetName}`
    );
    const meta = createElement("div", "audit-meta");

    meta.appendChild(
      createElement(
        "span",
        "",
        new Date(entry.createdAt).toLocaleString()
      )
    );
    meta.appendChild(createElement("span", "", `IP: ${entry.ip}`));

    item.appendChild(title);
    item.appendChild(summary);
    item.appendChild(meta);
    auditList.appendChild(item);
  });
}

async function loadSessions() {
  const payload = await authorizedJson("/api/auth/sessions");
  renderSessions(payload.sessions);
}

async function loadAdminPanel() {
  if (!state.user || state.user.role !== "admin") {
    adminShell.classList.add("hidden");
    return;
  }

  adminShell.classList.remove("hidden");

  const [overview, users, audit] = await Promise.all([
    authorizedJson("/api/admin/overview"),
    authorizedJson("/api/admin/users"),
    authorizedJson("/api/admin/audit?limit=30")
  ]);

  renderOverview(overview.overview);
  renderAdminUsers(users.users);
  renderAudit(audit.audit);
}

async function hydrateApp() {
  showApp(state.user);
  await loadSessions();
  await loadAdminPanel();
}

async function restoreSession() {
  try {
    await refreshSession();
    await hydrateApp();
    setStatus("Session restored.", "success");
  } catch (error) {
    state.accessToken = null;
    state.user = null;
    showAuth("login");
    setStatus("Log in to continue.", "neutral");
  }
}

tabButtons.forEach((button) => {
  button.addEventListener("click", () => {
    showAuth(button.dataset.tab);
    setStatus("");
  });
});

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();

  const formData = new FormData(loginForm);
  const email = formData.get("email");
  const password = formData.get("password");

  try {
    const payload = await requestJson("/api/auth/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ email, password })
    });

    state.accessToken = payload.accessToken;
    state.user = payload.user;
    loginForm.reset();
    await hydrateApp();
    setStatus(payload.message, "success");
  } catch (error) {
    setStatus(error.message, "error");
  }
});

registerForm.addEventListener("submit", async (event) => {
  event.preventDefault();

  const formData = new FormData(registerForm);
  const name = formData.get("name");
  const email = formData.get("email");
  const password = formData.get("password");

  try {
    const payload = await requestJson("/api/auth/register", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ name, email, password })
    });

    state.accessToken = payload.accessToken;
    state.user = payload.user;
    registerForm.reset();
    await hydrateApp();
    setStatus(payload.message, "success");
  } catch (error) {
    setStatus(error.message, "error");
  }
});

passwordForm.addEventListener("submit", async (event) => {
  event.preventDefault();

  const formData = new FormData(passwordForm);
  const currentPassword = formData.get("currentPassword");
  const newPassword = formData.get("newPassword");

  try {
    const payload = await authorizedJson("/api/auth/change-password", {
      method: "POST",
      body: JSON.stringify({ currentPassword, newPassword })
    });

    state.accessToken = payload.accessToken;
    state.user = payload.user;
    passwordForm.reset();
    await hydrateApp();
    setStatus(payload.message, "success");
  } catch (error) {
    setStatus(error.message, "error");
  }
});

logoutButton.addEventListener("click", async () => {
  try {
    await requestJson("/api/auth/logout", { method: "POST" });
  } catch (error) {
    setStatus(error.message, "error");
  } finally {
    state.accessToken = null;
    state.user = null;
    showAuth("login");
    setStatus("You have been logged out.", "success");
  }
});

sessionList.addEventListener("click", async (event) => {
  const target = event.target;

  if (!(target instanceof HTMLButtonElement)) {
    return;
  }

  if (target.dataset.action === "revoke-session") {
    try {
      await authorizedJson(`/api/auth/sessions/${target.dataset.sessionId}`, {
        method: "DELETE"
      });
      await loadSessions();
      setStatus("Session revoked.", "success");
    } catch (error) {
      setStatus(error.message, "error");
    }
  }
});

userTableBody.addEventListener("click", async (event) => {
  const target = event.target;

  if (!(target instanceof HTMLButtonElement)) {
    return;
  }

  try {
    if (target.dataset.action === "toggle-role") {
      await authorizedJson(`/api/admin/users/${target.dataset.userId}/role`, {
        method: "POST",
        body: JSON.stringify({ role: target.dataset.nextRole })
      });
    }

    if (target.dataset.action === "toggle-status") {
      await authorizedJson(`/api/admin/users/${target.dataset.userId}/status`, {
        method: "POST",
        body: JSON.stringify({ status: target.dataset.nextStatus })
      });
    }

    if (target.dataset.action === "unlock-user") {
      await authorizedJson(`/api/admin/users/${target.dataset.userId}/unlock`, {
        method: "POST"
      });
    }

    const me = await authorizedJson("/api/auth/me");
    state.user = me.user;
    showApp(state.user);
    await loadAdminPanel();
    setStatus("Admin action completed.", "success");
  } catch (error) {
    setStatus(error.message, "error");
  }
});

showAuth("login");
restoreSession();
