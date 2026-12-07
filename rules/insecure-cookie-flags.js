// A cookie call without options is insecure.
// ruleid: javascript.security.insecure-cookie-flags
res.cookie("session", token);

// ruleid: javascript.security.insecure-cookie-flags
response.cookie("session", token);

// Newly supported Express-style receiver names.
// ruleid: javascript.security.insecure-cookie-flags
reply.cookie("session", token);

// ruleid: javascript.security.insecure-cookie-flags
resObj.cookie("session", token);

// Missing attributes.
// ruleid: javascript.security.insecure-cookie-flags
res.cookie("session", token, {
  secure: true,
  sameSite: "strict",
});

// ruleid: javascript.security.insecure-cookie-flags
res.cookie("session", token, {
  httpOnly: false,
  secure: true,
  sameSite: "strict",
});

// ruleid: javascript.security.insecure-cookie-flags
res.cookie("session", token, {
  httpOnly: true,
  sameSite: "strict",
});

// ruleid: javascript.security.insecure-cookie-flags
res.cookie("session", token, {
  httpOnly: true,
  secure: false,
  sameSite: "strict",
});

// ruleid: javascript.security.insecure-cookie-flags
res.cookie("session", token, {
  httpOnly: true,
  secure: true,
});

// ruleid: javascript.security.insecure-cookie-flags
res.cookie("session", token, {
  httpOnly: true,
  secure: true,
  sameSite: false,
});

// ruleid: javascript.security.insecure-cookie-flags
res.cookie("external-session", token, {
  httpOnly: true,
  secure: false,
  sameSite: "none",
});

// ruleid: javascript.security.insecure-cookie-flags
res.cookie("external-session", token, {
  httpOnly: true,
  sameSite: "none",
});

// Multiple insecure attributes produce one finding for the call.
// ruleid: javascript.security.insecure-cookie-flags
res.cookie("session", token, {
  httpOnly: false,
  secure: false,
  sameSite: false,
});

// Same-file const options object.
const insecureCookieOptions = {
  httpOnly: false,
  secure: true,
  sameSite: "strict",
};
// ruleid: javascript.security.insecure-cookie-flags
res.cookie("session", token, insecureCookieOptions);

const insecureMissingCookieOptions = {
  secure: true,
};
// ruleid: javascript.security.insecure-cookie-flags
response.cookie("session", token, insecureMissingCookieOptions);

// Positive let and var object-literal cases.
let insecureLetCookieOptions = {
  httpOnly: true,
  secure: false,
  sameSite: "lax",
};
// ruleid: javascript.security.insecure-cookie-flags
res.cookie("session", token, insecureLetCookieOptions);

var insecureVarCookieOptions = {
  httpOnly: true,
  secure: true,
};
// ruleid: javascript.security.insecure-cookie-flags
reply.cookie("session", token, insecureVarCookieOptions);

var insecureVarNoneCookieOptions = {
  httpOnly: true,
  sameSite: "none",
};
// ruleid: javascript.security.insecure-cookie-flags
resObj.cookie("session", token, insecureVarNoneCookieOptions);

// Fully secure const, let, and var object-literal cases.
const secureConstCookieOptions = {
  httpOnly: true,
  secure: true,
  sameSite: "strict",
};
// ok: javascript.security.insecure-cookie-flags
res.cookie("session", token, secureConstCookieOptions);

let secureLetCookieOptions = {
  httpOnly: true,
  secure: true,
  sameSite: "lax",
};
// ok: javascript.security.insecure-cookie-flags
reply.cookie("session", token, secureLetCookieOptions);

var secureVarCookieOptions = {
  httpOnly: true,
  secure: true,
  sameSite: "none",
};
// ok: javascript.security.insecure-cookie-flags
resObj.cookie("session", token, secureVarCookieOptions);

// Fully protected configurations are allowed.
// ok: javascript.security.insecure-cookie-flags
res.cookie("session", token, {
  httpOnly: true,
  secure: true,
  sameSite: "strict",
});

// ok: javascript.security.insecure-cookie-flags
res.cookie("preferences", value, {
  httpOnly: true,
  secure: true,
  sameSite: "lax",
});

// ok: javascript.security.insecure-cookie-flags
res.cookie("external-session", token, {
  httpOnly: true,
  secure: true,
  sameSite: "none",
});

// ok: javascript.security.insecure-cookie-flags
res.cookie("session", token, {
  httpOnly: true,
  secure: true,
  sameSite: "strict",
});

// ok: javascript.security.insecure-cookie-flags
response.cookie("session", token, {
  httpOnly: true,
  secure: true,
  sameSite: "lax",
});

// Unrelated objects and methods are not cookie findings.
// ok: javascript.security.insecure-cookie-flags
const unrelated = {
  httpOnly: false,
  secure: false,
  sameSite: "none",
};

// ok: javascript.security.insecure-cookie-flags
other.cookie("session", token, {
  httpOnly: false,
  secure: false,
  sameSite: false,
});

// ok: javascript.security.insecure-cookie-flags
client.cookie("session", token, {
  httpOnly: false,
  secure: false,
  sameSite: false,
});

// ok: javascript.security.insecure-cookie-flags
database.cookie("session", token);

// Dynamic values that cannot be established as insecure are allowed.
// ok: javascript.security.insecure-cookie-flags
res.cookie("session", token, {
  httpOnly: httpOnlySetting,
  secure: secureSetting,
  sameSite: sameSiteSetting,
});

// Same-file const secure options are allowed.
const secureCookieOptions = {
  httpOnly: true,
  secure: true,
  sameSite: "none",
};
// ok: javascript.security.insecure-cookie-flags
response.cookie("session", token, secureCookieOptions);


// ruleid: javascript.security.insecure-cookie-flags
res.cookie("session", token, {
  httpOnly: true,
  secure: secureSetting,
  sameSite: "none"
});

// Raw Set-Cookie headers are detected separately.
// ruleid: javascript.security.insecure-cookie-flags
res.setHeader("Set-Cookie", "session=abc");

// ruleid: javascript.security.insecure-cookie-flags
reply.setHeader("set-cookie", "session=abc; HttpOnly");

// ruleid: javascript.security.insecure-cookie-flags
resObj.setHeader("SET-COOKIE", "session=abc; Secure; SameSite=Strict");

// ruleid: javascript.security.insecure-cookie-flags
response.setHeader("Set-Cookie", "session=abc; HttpOnly; SameSite=None");

// ruleid: javascript.security.insecure-cookie-flags
res.setHeader("Set-Cookie", [
  "preferences=light",
  "session=abc; HttpOnly; Secure",
]);

// Attribute names in cookie values are not enough for HttpOnly.
// ruleid: javascript.security.insecure-cookie-flags
res.setHeader(
  "Set-Cookie",
  "session=HttpOnly; Secure; SameSite=Lax"
);

// A similarly named attribute does not satisfy Secure.
// ruleid: javascript.security.insecure-cookie-flags
res.setHeader(
  "Set-Cookie",
  "session=abc; HttpOnly; NotSecure; SameSite=Lax"
);

// Fully protected raw cookie strings are allowed.
// ok: javascript.security.insecure-cookie-flags
res.setHeader("Set-Cookie", "session=abc; HttpOnly; Secure; SameSite=Strict");

// ok: javascript.security.insecure-cookie-flags
response.setHeader("set-cookie", "session=abc; HttpOnly; Secure; SameSite=None");

// ok: javascript.security.insecure-cookie-flags
resObj.setHeader("Set-Cookie", [
  "session=abc; HttpOnly; Secure; SameSite=Lax",
  "preferences=light; HttpOnly; Secure; SameSite=Strict",
]);

// Unrelated headers and unrelated receivers are allowed.
// ok: javascript.security.insecure-cookie-flags
res.setHeader("Content-Type", "text/html");

// ok: javascript.security.insecure-cookie-flags
client.setHeader("Set-Cookie", "session=abc");

// ok: javascript.security.insecure-cookie-flags
database.setHeader("Set-Cookie", "session=abc");