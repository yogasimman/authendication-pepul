const express = require("express");
const dotenv = require("dotenv");
const fs = require("fs");
const path = require("path");
const { randomUUID } = require("crypto");
const multer = require("multer");
const {
  generateKeyPair,
  exportJWK,
  SignJWT,
  jwtVerify,
  decodeProtectedHeader,
} = require("jose");

dotenv.config();

const app = express();
const upload = multer();

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, Platform, Device-Id, WebDeviceToken, X-Temp-Token");

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }

  next();
});

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const PORT = Number(process.env.PORT || 3020);
const ISSUER = process.env.ISSUER || "workfast";
const ACCESS_TOKEN_TTL = process.env.ACCESS_TOKEN_TTL || "15m";
const REFRESH_TOKEN_TTL = process.env.REFRESH_TOKEN_TTL || "30d";
const TURNSTILE_MODE = process.env.TURNSTILE_MODE || "bypass";
const TURNSTILE_EXPECTED_TOKEN = process.env.TURNSTILE_EXPECTED_TOKEN || "";
const DEFAULT_LOCAL_TEST_OTP = "777777";
const LEGACY_LOCAL_TEST_OTP = "77777";
const LOCAL_TEST_OTP = String(process.env.LOCAL_TEST_OTP || DEFAULT_LOCAL_TEST_OTP);

const DATA_DIR = path.join(__dirname, "..", "data");
const DATA_FILE = path.join(DATA_DIR, "db.json");
const DEFAULT_COMPANY_NAME = "yogasimman";
const DEFAULT_OWNER_EMAIL = "ryogasimman@gmail.com";
const DEFAULT_OWNER_NAME = "Yogasimman Owner";

let signingKid = "local-kid-1";
let privateKey;
let publicKey;
let jwks = { keys: [] };

const refreshStore = new Map();
const otpSessions = new Map();

function normalizeEmail(value) {
  return String(value || "").trim().toLowerCase();
}

function isValidOtp(enteredOtp, sessionOtp) {
  const normalizedEntered = String(enteredOtp || "").trim();
  const normalizedSession = String(sessionOtp || "").trim();

  if (!normalizedEntered) return false;
  if (normalizedEntered === normalizedSession) return true;
  if (normalizedEntered === LOCAL_TEST_OTP) return true;

  // Keep local backward compatibility if the OTP is not explicitly configured.
  if (!process.env.LOCAL_TEST_OTP && normalizedEntered === LEGACY_LOCAL_TEST_OTP) {
    return true;
  }

  return false;
}

function ensureDataFile() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }

  if (!fs.existsSync(DATA_FILE)) {
    const initial = {
      companies: [],
      users: [],
      meta: {
        createdAt: new Date().toISOString(),
      },
    };
    fs.writeFileSync(DATA_FILE, JSON.stringify(initial, null, 2));
  }
}

function loadDb() {
  ensureDataFile();
  const raw = fs.readFileSync(DATA_FILE, "utf8");
  return JSON.parse(raw);
}

function saveDb(db) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2));
}

function nextId(items, field, startAt) {
  if (!Array.isArray(items) || items.length === 0) return startAt;
  return Math.max(...items.map((it) => Number(it[field] || 0))) + 1;
}

let db = loadDb();

function slugifyName(value) {
  return String(value || "workspace")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "") || "workspace";
}

function getOrCreateDefaultCompany() {
  let company = db.companies.find(
    (c) => String(c.companyName || "").toLowerCase() === DEFAULT_COMPANY_NAME
  );

  if (!company) {
    company = {
      companyId: nextId(db.companies, "companyId", 91001),
      companyName: DEFAULT_COMPANY_NAME,
      companyUrl: `${slugifyName(DEFAULT_COMPANY_NAME)}.local`,
      ownerUserId: null,
      createdAt: new Date().toISOString(),
    };
    db.companies.push(company);
  }

  return company;
}

function seedDefaultOwner() {
  const company = getOrCreateDefaultCompany();
  const email = normalizeEmail(DEFAULT_OWNER_EMAIL);

  let owner = db.users.find((u) => normalizeEmail(u.userEmail) === email);
  if (!owner) {
    owner = {
      userId: nextId(db.users, "userId", 1001),
      userEmail: email,
      userName: DEFAULT_OWNER_NAME,
      userType: "Owner",
      userStatus: "Active",
      companyId: company.companyId,
      loginType: "EMAIL",
      signupType: "EMAIL",
      createdAt: new Date().toISOString(),
    };
    db.users.push(owner);
  } else {
    owner.companyId = owner.companyId || company.companyId;
    owner.userType = owner.userType || "Owner";
    owner.userStatus = owner.userStatus || "Active";
  }

  company.ownerUserId = owner.userId;
  saveDb(db);
}

function findUserByEmail(email) {
  const normalized = normalizeEmail(email);
  return db.users.find((u) => normalizeEmail(u.userEmail) === normalized);
}

function ensureUserByEmail(email, fallbackName = "Local User") {
  const normalized = normalizeEmail(email);
  const company = getOrCreateDefaultCompany();

  let user = findUserByEmail(normalized);
  if (!user) {
    user = {
      userId: nextId(db.users, "userId", 1001),
      userEmail: normalized,
      userName: fallbackName,
      userType: normalized === normalizeEmail(DEFAULT_OWNER_EMAIL) ? "Owner" : "Admin",
      userStatus: "Active",
      companyId: company.companyId,
      loginType: "EMAIL",
      signupType: "EMAIL",
      createdAt: new Date().toISOString(),
    };
    db.users.push(user);
    saveDb(db);
  }

  return user;
}

function validateTurnstile(cloudFareToken) {
  if (TURNSTILE_MODE !== "enforce") {
    return { ok: true };
  }

  if (!cloudFareToken) {
    return { ok: false, message: "Cloudfare verification failed" };
  }

  if (TURNSTILE_EXPECTED_TOKEN && cloudFareToken !== TURNSTILE_EXPECTED_TOKEN) {
    return { ok: false, message: "Cloudfare verification failed" };
  }

  return { ok: true };
}

function toUnix(secondsFromNow) {
  return Math.floor(Date.now() / 1000) + secondsFromNow;
}

function parseDurationToSeconds(value) {
  const v = String(value).trim();
  const match = v.match(/^(\d+)([smhd])$/);
  if (!match) return 900;

  const num = Number(match[1]);
  const unit = match[2];

  if (unit === "s") return num;
  if (unit === "m") return num * 60;
  if (unit === "h") return num * 3600;
  if (unit === "d") return num * 86400;
  return 900;
}

const accessTtlSeconds = parseDurationToSeconds(ACCESS_TOKEN_TTL);
const refreshTtlSeconds = parseDurationToSeconds(REFRESH_TOKEN_TTL);

async function initKeys() {
  const pair = await generateKeyPair("RS256");
  privateKey = pair.privateKey;
  publicKey = pair.publicKey;

  const pubJwk = await exportJWK(publicKey);
  pubJwk.kid = signingKid;
  pubJwk.use = "sig";
  pubJwk.alg = "RS256";

  jwks = { keys: [pubJwk] };
}

async function issueAccessToken(payload) {
  const now = Math.floor(Date.now() / 1000);

  return new SignJWT(payload)
    .setProtectedHeader({ alg: "RS256", kid: signingKid, typ: "JWT" })
    .setIssuer(ISSUER)
    .setIssuedAt(now)
    .setExpirationTime(now + accessTtlSeconds)
    .sign(privateKey);
}

async function issueRefreshToken(payload) {
  const now = Math.floor(Date.now() / 1000);

  return new SignJWT(payload)
    .setProtectedHeader({ alg: "RS256", kid: signingKid, typ: "JWT" })
    .setIssuer(ISSUER)
    .setIssuedAt(now)
    .setExpirationTime(now + refreshTtlSeconds)
    .sign(privateKey);
}

async function issueUserTokenPair(user) {
  const accessToken = await issueAccessToken({
    user_id: user.userId,
    company_id: user.companyId,
    user_type: user.userType,
    user_status: user.userStatus,
  });

  const refreshToken = await issueRefreshToken({
    user_id: user.userId,
    token_type: "refresh",
  });

  const { payload: refreshPayload } = await jwtVerify(refreshToken, publicKey, {
    issuer: ISSUER,
    algorithms: ["RS256"],
  });

  refreshStore.set(refreshToken, {
    user_id: user.userId,
    exp: refreshPayload.exp,
  });

  return { accessToken, refreshToken };
}

function readBearerToken(req) {
  const auth = req.headers.authorization || "";
  if (!auth.startsWith("Bearer ")) return null;
  return auth.slice(7);
}

app.get("/health", (req, res) => {
  res.json({
    status: "ok",
    issuer: ISSUER,
    kid: signingKid,
    accessTokenTtl: ACCESS_TOKEN_TTL,
    refreshTokenTtl: REFRESH_TOKEN_TTL,
  });
});

app.get("/.well-known/jwks.json", (req, res) => {
  res.json(jwks);
});

app.post("/local/seed-admin", (req, res) => {
  db = loadDb();
  const company = getOrCreateDefaultCompany();

  const email = normalizeEmail(req.body?.email || DEFAULT_OWNER_EMAIL);
  const userName = String(req.body?.userName || DEFAULT_OWNER_NAME);

  let user = findUserByEmail(email);
  if (!user) {
    user = {
      userId: nextId(db.users, "userId", 1001),
      userEmail: email,
      userName,
      userType: "Owner",
      userStatus: "Active",
      companyId: company.companyId,
      loginType: "EMAIL",
      signupType: "EMAIL",
      createdAt: new Date().toISOString(),
    };
    db.users.push(user);
  } else {
    user.userType = "Owner";
    user.userStatus = "Active";
    user.companyId = company.companyId;
  }

  company.ownerUserId = user.userId;
  saveDb(db);

  res.json({
    statusCode: 200,
    message: "Seed admin ready",
    data: {
      company,
      user,
      localTestOtp: LOCAL_TEST_OTP,
    },
  });
});

app.get("/local/db", (req, res) => {
  db = loadDb();
  res.json({
    statusCode: 200,
    data: db,
  });
});

app.post("/api/v16/sendOTPAdminUser", (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const turnstile = validateTurnstile(req.body?.cloudFareToken);

  if (!email) {
    return res.status(400).json({ statusCode: 400, message: "Email is required" });
  }

  if (!turnstile.ok) {
    return res.status(422).json({ statusCode: 422, message: turnstile.message });
  }

  const sessionId = randomUUID();
  otpSessions.set(sessionId, {
    email,
    otp: LOCAL_TEST_OTP,
    expiresAt: Date.now() + 5 * 60 * 1000,
  });

  return res.json({
    statusCode: 200,
    message: "OTP sent successfully",
    sessionId,
    data: {
      otpTimer: "1:00",
      otpBypass: LOCAL_TEST_OTP,
    },
  });
});

app.post("/api/v16/sendEmail", (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const turnstile = validateTurnstile(req.body?.cloudFareToken);

  if (!email) {
    return res.status(400).json({ statusCode: 400, message: "Email is required" });
  }

  if (!turnstile.ok) {
    return res.status(422).json({ statusCode: 422, message: turnstile.message });
  }

  const sessionId = randomUUID();
  otpSessions.set(sessionId, {
    email,
    otp: LOCAL_TEST_OTP,
    expiresAt: Date.now() + 5 * 60 * 1000,
  });

  return res.json({
    statusCode: 200,
    message: "OTP sent successfully",
    sessionId,
    data: {
      otpTimer: "1:00",
      otpBypass: LOCAL_TEST_OTP,
    },
  });
});

app.post("/api/v16/verifyOTPAdminUser", async (req, res) => {
  try {
    const email = normalizeEmail(req.body?.email);
    const sessionId = String(req.body?.sessionId || "");
    const otp = String(req.body?.otp || "");

    if (!email || !sessionId || !otp) {
      return res.status(400).json({ statusCode: 400, message: "email, sessionId and otp are required" });
    }

    const session = otpSessions.get(sessionId);
    if (!session || session.email !== email) {
      return res.status(400).json({ statusCode: 400, message: "Invalid OTP session" });
    }

    if (Date.now() > session.expiresAt) {
      otpSessions.delete(sessionId);
      return res.status(400).json({ statusCode: 400, message: "OTP expired" });
    }

    if (!isValidOtp(otp, session.otp)) {
      return res.status(400).json({ statusCode: 400, message: "Invalid OTP" });
    }

    db = loadDb();
    const user = ensureUserByEmail(email, "Local Admin User");
    const tempToken = await issueAccessToken({
      user_id: user.userId,
      company_id: user.companyId,
      user_type: user.userType,
      user_status: user.userStatus,
      token_type: "temp",
    });

    otpSessions.delete(sessionId);

    return res.json({
      statusCode: 200,
      message: "OTP verified",
      tempToken,
      sessionId,
      data: {
        userId: user.userId,
        companyId: user.companyId,
        email: user.userEmail,
      },
    });
  } catch (err) {
    return res.status(500).json({ statusCode: 500, message: "OTP verification failed", error: err.message });
  }
});

app.post("/api/v16/newValidateOTP", async (req, res) => {
  try {
    const email = normalizeEmail(req.body?.email);
    const sessionId = String(req.body?.sessionId || "");
    const otp = String(req.body?.otp || "");

    if (!email || !otp) {
      return res.status(400).json({ statusCode: 400, message: "email and otp are required" });
    }

    let activeSession;
    if (sessionId) {
      activeSession = otpSessions.get(sessionId);
    }

    if (!activeSession) {
      for (const [id, session] of otpSessions.entries()) {
        if (session.email === email) {
          activeSession = session;
          break;
        }
      }
    }

    if (!activeSession || activeSession.email !== email) {
      return res.status(400).json({ statusCode: 400, message: "Invalid OTP session" });
    }

    if (Date.now() > activeSession.expiresAt) {
      return res.status(400).json({ statusCode: 400, message: "OTP expired" });
    }

    if (!isValidOtp(otp, activeSession.otp)) {
      return res.status(400).json({ statusCode: 400, message: "Invalid OTP" });
    }

    db = loadDb();
    const user = ensureUserByEmail(email, "Local Admin User");
    const tempToken = await issueAccessToken({
      user_id: user.userId,
      company_id: user.companyId,
      user_type: user.userType,
      user_status: user.userStatus,
      token_type: "temp",
    });

    return res.json({
      statusCode: 200,
      message: "OTP verified",
      tempToken,
      sessionId: sessionId || null,
      data: {
        userId: user.userId,
        companyId: user.companyId,
        email: user.userEmail,
      },
    });
  } catch (err) {
    return res.status(500).json({ statusCode: 500, message: "OTP verification failed", error: err.message });
  }
});

app.post("/api/v16/validateOTP", async (req, res) => {
  try {
    const email = normalizeEmail(req.body?.email);
    const otp = String(req.body?.otp || "");

    if (!email || !otp) {
      return res.status(400).json({ statusCode: 400, message: "email and otp are required" });
    }

    let activeSession;
    for (const session of otpSessions.values()) {
      if (session.email === email) {
        activeSession = session;
        break;
      }
    }

    if (!activeSession) {
      return res.status(400).json({ statusCode: 400, message: "Invalid OTP session" });
    }

    if (Date.now() > activeSession.expiresAt) {
      return res.status(400).json({ statusCode: 400, message: "OTP expired" });
    }

    if (!isValidOtp(otp, activeSession.otp)) {
      return res.status(400).json({ statusCode: 400, message: "Invalid OTP" });
    }

    db = loadDb();
    const user = ensureUserByEmail(email, "Local Admin User");
    const tempToken = await issueAccessToken({
      user_id: user.userId,
      company_id: user.companyId,
      user_type: user.userType,
      user_status: user.userStatus,
      token_type: "temp",
    });

    return res.json({
      statusCode: 200,
      message: "OTP verified",
      tempToken,
      data: {
        userId: user.userId,
        companyId: user.companyId,
        email: user.userEmail,
      },
    });
  } catch (err) {
    return res.status(500).json({ statusCode: 500, message: "OTP verification failed", error: err.message });
  }
});

app.post("/api/v16/userWorkspaces", async (req, res) => {
  try {
    db = loadDb();
    const email = normalizeEmail(req.body?.email || req.body?.userEmail);
    const user = findUserByEmail(email);

    if (!user) {
      return res.json({
        statusCode: 200,
        data: {
          loginData: { email, loginType: "EMAIL" },
          workspaceData: [],
          tempToken: null,
        },
      });
    }

    const company = db.companies.find((c) => c.companyId === user.companyId) || getOrCreateDefaultCompany();
    const tempToken = await issueAccessToken({
      user_id: user.userId,
      company_id: user.companyId,
      user_type: user.userType,
      user_status: user.userStatus,
      token_type: "temp",
    });

    return res.json({
      statusCode: 200,
      data: {
        loginData: {
          email: user.userEmail,
          loginType: "EMAIL",
        },
        tempToken,
        workspaceData: [
          {
            workspaceId: company.companyId,
            workspaceName: company.companyName,
            workspaceUrl: company.companyUrl,
            status: "JOIN",
            userId: user.userId,
            userEmail: user.userEmail,
            refreshToken: "",
          },
        ],
      },
    });
  } catch (err) {
    return res.status(500).json({ statusCode: 500, message: "Unable to fetch workspace list", error: err.message });
  }
});

app.post("/api/v16/userWorkspaceList", async (req, res) => {
  try {
    db = loadDb();
    const email = normalizeEmail(req.body?.userEmail || req.body?.email);
    const user = findUserByEmail(email);

    if (!user) {
      return res.json({ statusCode: 200, data: [] });
    }

    const company = db.companies.find((c) => c.companyId === user.companyId) || getOrCreateDefaultCompany();
    return res.json({
      statusCode: 200,
      data: [
        {
          workspaceId: company.companyId,
          workspaceName: company.companyName,
          workspaceUrl: company.companyUrl,
          status: "JOIN",
          userId: user.userId,
          userEmail: user.userEmail,
        },
      ],
    });
  } catch (err) {
    return res.status(500).json({ statusCode: 500, message: "Unable to fetch workspace list", error: err.message });
  }
});

app.post("/api/v16/getUserInfoWorkSpace", async (req, res) => {
  try {
    db = loadDb();
    const userId = Number(req.body?.userId);
    const user = db.users.find((u) => u.userId === userId);

    if (!user) {
      return res.status(404).json({ statusCode: 404, message: "User not found" });
    }

    const company = db.companies.find((c) => c.companyId === user.companyId) || getOrCreateDefaultCompany();
    const { accessToken, refreshToken } = await issueUserTokenPair(user);

    return res.json({
      statusCode: 200,
      data: {
        userToken: accessToken,
        refreshToken,
        userId: user.userId,
        companyId: company.companyId,
        userName: user.userName,
        userImage: "",
        emailId: user.userEmail,
        companyUrl: company.companyUrl,
        companyName: company.companyName,
      },
    });
  } catch (err) {
    return res.status(500).json({ statusCode: 500, message: "Unable to load workspace user", error: err.message });
  }
});

app.post("/api/v16/createWorkspace", async (req, res) => {
  try {
    db = loadDb();
    const email = normalizeEmail(req.body?.email || req.body?.userEmail || DEFAULT_OWNER_EMAIL);
    const workspaceName = String(req.body?.workspaceName || req.body?.companyName || DEFAULT_COMPANY_NAME).trim();
    const companyName = workspaceName || DEFAULT_COMPANY_NAME;

    const user = ensureUserByEmail(email, "Workspace Owner");

    const company = {
      companyId: nextId(db.companies, "companyId", 91001),
      companyName,
      companyUrl: `${slugifyName(companyName)}.local`,
      ownerUserId: user.userId,
      createdAt: new Date().toISOString(),
    };
    db.companies.push(company);

    user.companyId = company.companyId;
    user.userType = "Owner";
    user.userStatus = "Active";

    saveDb(db);

    const { accessToken, refreshToken } = await issueUserTokenPair(user);

    return res.json({
      statusCode: 200,
      message: "Workspace created",
      data: {
        userToken: accessToken,
        refreshToken,
        userId: user.userId,
        companyId: company.companyId,
        userName: user.userName,
        userImage: "",
        emailId: user.userEmail,
        companyUrl: company.companyUrl,
        companyName: company.companyName,
      },
    });
  } catch (err) {
    return res.status(500).json({ statusCode: 500, message: "Workspace creation failed", error: err.message });
  }
});

app.post("/api/v16/joinWorkspace", upload.none(), async (req, res) => {
  try {
    db = loadDb();

    const authHeader = String(req.headers.authorization || "");
    const bearerToken = authHeader.startsWith("Bearer ")
      ? authHeader.slice(7)
      : "";

    let tokenUserId = 0;
    if (bearerToken) {
      try {
        const { payload } = await jwtVerify(bearerToken, publicKey, {
          issuer: ISSUER,
          algorithms: ["RS256"],
        });
        tokenUserId = Number(payload?.user_id || 0);
      } catch {
        tokenUserId = 0;
      }
    }

    const requestedWorkspaceId = Number(
      req.body?.workspaceId || req.body?.companyId || 0
    );
    const requestedEmail = normalizeEmail(req.body?.userEmail || "");
    const requestedName = String(req.body?.userName || "").trim();

    let user = tokenUserId
      ? db.users.find((u) => u.userId === tokenUserId)
      : null;

    if (!user && requestedEmail) {
      user = findUserByEmail(requestedEmail);
    }

    if (!user) {
      user = ensureUserByEmail(
        requestedEmail || DEFAULT_OWNER_EMAIL,
        requestedName || "Joined User"
      );
      db = loadDb();
      user = db.users.find((u) => u.userId === user.userId) || user;
    }

    if (requestedName) {
      user.userName = requestedName;
    }

    const company = requestedWorkspaceId
      ? db.companies.find((c) => c.companyId === requestedWorkspaceId) ||
        getOrCreateDefaultCompany()
      : getOrCreateDefaultCompany();

    user.companyId = company.companyId;
    user.userStatus = "Active";
    user.userType = user.userType || "Admin";

    saveDb(db);

    const { accessToken, refreshToken } = await issueUserTokenPair(user);

    return res.json({
      statusCode: 200,
      message: "Workspace joined",
      data: {
        userToken: accessToken,
        refreshToken,
        userId: user.userId,
        companyId: company.companyId,
        userName: user.userName,
        userImage: "",
        emailId: user.userEmail,
        companyUrl: company.companyUrl,
        companyName: company.companyName,
      },
    });
  } catch (err) {
    return res
      .status(500)
      .json({ statusCode: 500, message: "Workspace join failed", error: err.message });
  }
});

app.post("/auth/login", async (req, res) => {
  try {
    db = loadDb();
    const userId = Number(req.body.user_id || req.body.userId || 1001);
    const companyId = Number(req.body.company_id || req.body.companyId || 91001);
    const userType = req.body.user_type || req.body.userType || "Owner";
    const userStatus = req.body.user_status || req.body.userStatus || "Active";
    const userEmail = normalizeEmail(req.body.user_email || req.body.userEmail || DEFAULT_OWNER_EMAIL);
    const userName = String(req.body.user_name || req.body.userName || DEFAULT_OWNER_NAME);

    let user = db.users.find((u) => u.userId === userId);
    if (!user) {
      user = {
        userId,
        userEmail,
        userName,
        userType,
        userStatus,
        companyId,
        loginType: "EMAIL",
        signupType: "EMAIL",
        createdAt: new Date().toISOString(),
      };
      db.users.push(user);
      saveDb(db);
    }

    const tokenPayload = {
      user_id: userId,
      company_id: companyId,
      user_type: userType,
      user_status: userStatus,
    };

    const accessToken = await issueAccessToken(tokenPayload);
    const refreshToken = await issueRefreshToken({
      user_id: userId,
      token_type: "refresh",
    });

    const { payload: refreshPayload } = await jwtVerify(refreshToken, publicKey, {
      issuer: ISSUER,
      algorithms: ["RS256"],
    });

    refreshStore.set(refreshToken, {
      user_id: userId,
      exp: refreshPayload.exp,
    });

    res.json({
      statusCode: 200,
      message: "Login success",
      data: {
        userToken: accessToken,
        refreshToken,
        userId,
        companyId,
        userType,
        userStatus,
        expiresAt: toUnix(accessTtlSeconds),
      },
    });
  } catch (err) {
    res.status(500).json({ statusCode: 500, message: "Login failed", error: err.message });
  }
});

app.post("/auth/refresh", async (req, res) => {
  try {
    const refreshToken = req.body.refreshToken;
    if (!refreshToken) {
      return res.status(400).json({ statusCode: 400, message: "refreshToken is required" });
    }

    if (!refreshStore.has(refreshToken)) {
      return res.status(401).json({ statusCode: 401, message: "Refresh token revoked or unknown" });
    }

    const { payload, protectedHeader } = await jwtVerify(refreshToken, publicKey, {
      issuer: ISSUER,
      algorithms: ["RS256"],
    });

    if (protectedHeader.kid !== signingKid) {
      return res.status(401).json({ statusCode: 401, message: "Invalid kid" });
    }

    if (payload.token_type !== "refresh") {
      return res.status(401).json({ statusCode: 401, message: "Invalid token type" });
    }

    const userId = Number(payload.user_id);

    const newAccessToken = await issueAccessToken({
      user_id: userId,
      company_id: 91001,
      user_type: "Owner",
      user_status: "Active",
    });

    const newRefreshToken = await issueRefreshToken({
      user_id: userId,
      token_type: "refresh",
    });

    refreshStore.delete(refreshToken);

    const { payload: newRefreshPayload } = await jwtVerify(newRefreshToken, publicKey, {
      issuer: ISSUER,
      algorithms: ["RS256"],
    });

    refreshStore.set(newRefreshToken, {
      user_id: userId,
      exp: newRefreshPayload.exp,
    });

    return res.json({
      statusCode: 200,
      message: "Token refreshed",
      data: {
        userToken: newAccessToken,
        refreshToken: newRefreshToken,
        userId,
        expiresAt: toUnix(accessTtlSeconds),
      },
    });
  } catch (err) {
    return res.status(401).json({ statusCode: 401, message: "Refresh failed", error: err.message });
  }
});

app.post("/api/v16/refresh", async (req, res) => {
  try {
    const refreshToken = req.body.refreshToken;
    if (!refreshToken) {
      return res.status(400).json({ statusCode: 400, message: "refreshToken is required" });
    }

    if (!refreshStore.has(refreshToken)) {
      return res.status(401).json({ statusCode: 401, message: "Refresh token revoked or unknown" });
    }

    const { payload } = await jwtVerify(refreshToken, publicKey, {
      issuer: ISSUER,
      algorithms: ["RS256"],
    });

    const userId = Number(payload.user_id);
    db = loadDb();
    const user = db.users.find((u) => u.userId === userId);

    if (!user) {
      return res.status(404).json({ statusCode: 404, message: "User not found" });
    }

    const { accessToken, refreshToken: newRefreshToken } = await issueUserTokenPair(user);
    refreshStore.delete(refreshToken);

    return res.json({
      statusCode: 200,
      message: "Token refreshed",
      data: {
        userToken: accessToken,
        refreshToken: newRefreshToken,
        userId,
        expiresAt: toUnix(accessTtlSeconds),
      },
    });
  } catch (err) {
    return res.status(401).json({ statusCode: 401, message: "Refresh failed", error: err.message });
  }
});

app.get("/auth/verify", async (req, res) => {
  try {
    const token = readBearerToken(req);
    if (!token) {
      return res.status(401).json({ statusCode: 401, message: "Missing Authorization header" });
    }

    const header = decodeProtectedHeader(token);
    if (header.alg !== "RS256") {
      return res.status(401).json({ statusCode: 401, message: "Invalid alg" });
    }

    const { payload } = await jwtVerify(token, publicKey, {
      issuer: ISSUER,
      algorithms: ["RS256"],
    });

    return res.json({
      statusCode: 200,
      message: "Token valid",
      data: payload,
    });
  } catch (err) {
    return res.status(401).json({ statusCode: 401, message: "Invalid token", error: err.message });
  }
});

app.use("*", (req, res) => {
  res.status(404).json({ statusCode: 404, message: "ROUTE_NOT_FOUND" });
});

initKeys()
  .then(() => {
    db = loadDb();
    seedDefaultOwner();

    app.listen(PORT, () => {
      console.log(`Authendiation server running on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error("Failed to initialize keys", err);
    process.exit(1);
  });
