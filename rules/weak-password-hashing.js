
import * as crypto from "crypto";
import * as nodeCrypto from "node:crypto";


const commonCrypto = require("crypto");
const nodeCommonCrypto = require("node:crypto");

// ==========================================
// Positive: conventional crypto namespace
// ==========================================

// ruleid: javascript.password.weak-hashing
const commonJsMd5 = crypto.createHash("md5").update(password).digest("hex");

// ruleid: javascript.password.weak-hashing
const commonJsSha1 = crypto.createHash("sha1").update(passwd).digest("hex");

// ruleid: javascript.password.weak-hashing
const commonJsSha256 = crypto.createHash("sha256").update(passphrase).digest("hex");

// ruleid: javascript.password.weak-hashing
const commonJsSha512 = crypto.createHash("sha512").update(pwd).digest("hex");

// ==========================================
// Positive: ESM namespace import
// ==========================================

// ruleid: javascript.password.weak-hashing
const esmCryptoPassword = crypto.createHash("sha256").update(user.password).digest("hex");

// ruleid: javascript.password.weak-hashing
const esmCryptoAccount = crypto.createHash("sha1").update(account.password).digest("hex");

// ==========================================
// Positive: ESM node:crypto namespace
// ==========================================

// ruleid: javascript.password.weak-hashing
const esmNodeCrypto = nodeCrypto.createHash("sha256").update(password).digest("hex");

// ruleid: javascript.password.weak-hashing
const esmNodeCryptoCredentials = nodeCrypto.createHash("md5").update(credentials).digest("hex");

// ==========================================
// Positive: CommonJS namespace
// ==========================================

// ruleid: javascript.password.weak-hashing
const commonJsNamespace = commonCrypto.createHash("sha256").update(password).digest("hex");

// ruleid: javascript.password.weak-hashing
const commonJsNamespaceProperty = commonCrypto.createHash("sha512").update(user.password).digest("hex");

// ==========================================
// Positive: CommonJS node:crypto namespace
// ==========================================

// ruleid: javascript.password.weak-hashing
const nodeCommonJsNamespace = nodeCommonCrypto.createHash("sha1").update(password).digest("hex");

// ==========================================
// Positive: uppercase algorithm names
// ==========================================

// ruleid: javascript.password.weak-hashing
const uppercaseAlgorithm = crypto.createHash("SHA256").update(password).digest("hex");

// ==========================================
// Negative: unrelated data
// ==========================================

// ok: javascript.password.weak-hashing
const fileBufferHash = crypto.createHash("md5").update(fileBuffer).digest("hex");

// ok: javascript.password.weak-hashing
const checksumHash = crypto.createHash("sha1").update(checksum).digest("hex");

// ok: javascript.password.weak-hashing
const requestBodyHash = crypto.createHash("sha256").update(requestBody).digest("hex");

// ok: javascript.password.weak-hashing
const fileContentsHash = crypto.createHash("md5").update(fileContents).digest("hex");

// ==========================================
// Negative: password-specific algorithms
// ==========================================

// ok: javascript.password.weak-hashing
const argonHash = await argon2.hash(password);

// ok: javascript.password.weak-hashing
const bcryptHash = await bcrypt.hash(password, 12);

// ok: javascript.password.weak-hashing
const scryptHash = crypto.scryptSync(password, salt, 64);

// ==========================================
// Negative: bare createHash calls
// ==========================================

// ok: javascript.password.weak-hashing
const bareHash = createHash("md5").update(password).digest("hex");

function createHashCustom(algorithm) {
  return customHasher(algorithm);
}

// ok: javascript.password.weak-hashing
const customHash = createHashCustom("md5").update(password).digest("hex");

// ==========================================
// Negative: named imports are unsupported
// ==========================================


