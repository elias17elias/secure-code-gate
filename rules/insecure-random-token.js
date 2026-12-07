// ruleid: javascript.security.insecure-random-token
const token = Math.random().toString(36);

// ruleid: javascript.security.insecure-random-token
const authToken = `token-${Date.now()}`;

// ruleid: javascript.security.insecure-random-token
const accessToken = Math.random() + Date.now();

// ruleid: javascript.security.insecure-random-token
let refreshToken = Math.random();

// ruleid: javascript.security.insecure-random-token
var sessionToken = Date.now();

// ruleid: javascript.security.insecure-random-token
const sessionId = Math.random();

// ruleid: javascript.security.insecure-random-token
const jwt = Date.now().toString();

// ruleid: javascript.security.insecure-random-token
const apiKey = Math.random();

// ruleid: javascript.security.insecure-random-token
const secret = Math.random();

// ruleid: javascript.security.insecure-random-token
const resetToken = Math.random();

// ruleid: javascript.security.insecure-random-token
const passwordResetToken = Date.now();

// ruleid: javascript.security.insecure-random-token
const verificationToken = Math.random();

// ruleid: javascript.security.insecure-random-token
const verificationCode = Date.now();

// ruleid: javascript.security.insecure-random-token
const otp = Math.random();

// ruleid: javascript.security.insecure-random-token
const confirmationCode = Date.now();

// ruleid: javascript.security.insecure-random-token
const recoveryCode = Math.random();

// ruleid: javascript.security.insecure-random-token
const csrfToken = Date.now();

// ruleid: javascript.security.insecure-random-token
const nonce = Math.random();

// ruleid: javascript.security.insecure-random-token
const state = Date.now();

// ruleid: javascript.security.insecure-random-token
const challenge = Math.random();

// ruleid: javascript.security.insecure-random-token
const inviteToken = Date.now();

// ruleid: javascript.security.insecure-random-token
account.sessionId = Math.random();

// ruleid: javascript.security.insecure-random-token
const recovery = { recoveryCode: Date.now() };

// ruleid: javascript.security.insecure-random-token
createSessionToken(Math.random());

// ruleid: javascript.security.insecure-random-token
generateResetToken(Date.now());

// ruleid: javascript.security.insecure-random-token
generateToken(Math.random().toString(36));

// ruleid: javascript.security.insecure-random-token
createResetToken(Date.now().toString());

// ruleid: javascript.security.insecure-random-token
generateToken(Math.random() + Date.now());

// ruleid: javascript.security.insecure-random-token
generateToken(new Date().getTime());

// ok: javascript.security.insecure-random-token
createSessionToken(crypto.randomUUID());

// ok: javascript.security.insecure-random-token
logMetric(Math.random());

// ok: javascript.security.insecure-random-token
logMetric(Math.random().toString(36));

// ok: javascript.security.insecure-random-token
measureDuration(Date.now());

// ok: javascript.security.insecure-random-token
logMetric(Math.random() + Date.now());

// ok: javascript.security.insecure-random-token
createSession(Math.random());

// ruleid: javascript.security.insecure-random-token
res.json({ token: Math.random() });

function makeSessionResponse() {
  // ruleid: javascript.security.insecure-random-token
  return { sessionId: Date.now() };
}

// ruleid: javascript.security.insecure-random-token
const nestedCredentials = {
  // ruleid: javascript.security.insecure-random-token
  credentials: {
    "apiKey": Math.random(),
  },
};

// ruleid: javascript.security.insecure-random-token
const datedPayload = {
  // ruleid: javascript.security.insecure-random-token
  data: {
    verificationCode: new Date().getTime(),
  },
};

// ruleid: javascript.security.insecure-random-token
const quotedRecovery = {
  "resetToken": Date.now(),
};

// ruleid: javascript.security.insecure-random-token
const computedToken = {
  ["token"]: Math.random(),
};

// ok: javascript.security.insecure-random-token
const computedCount = {
  ["count"]: Math.random(),
};

// ok: javascript.security.insecure-random-token
const unrelatedObject = {
  count: Math.random(),
  createdAt: Date.now(),
};

// ok: javascript.security.insecure-random-token
const unrelatedNestedObject = {
  metadata: {
    count: Math.random(),
  },
};

{
  // ruleid: javascript.security.insecure-random-token
  const token = new Date().getTime();
}

{
  // ruleid: javascript.security.insecure-random-token
  const nonce = new Date().valueOf();
}

// ruleid: javascript.security.insecure-random-token
refreshToken = new Date().getTime();

// ruleid: javascript.security.insecure-random-token
session.nonce = new Date().valueOf();

// ok: javascript.security.insecure-random-token
const createdAt = new Date().getTime();

// ok: javascript.security.insecure-random-token
const timestamp = new Date().toISOString();

// ok: javascript.security.insecure-random-token
const token = new Date().toISOString();

// ok: javascript.security.insecure-random-token
const timedNonce = performance.now();

// ruleid: javascript.security.insecure-random-token
verificationCode = Date.now();

// ok: javascript.security.insecure-random-token
const token = crypto.randomBytes(32).toString("hex");

// ok: javascript.security.insecure-random-token
const sessionId = crypto.randomUUID();

// ok: javascript.security.insecure-random-token
const inviteToken = nodeCrypto.randomBytes(24);

// ok: javascript.security.insecure-random-token
const fileSuffix = Math.random();
