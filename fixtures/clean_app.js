// Sample clean fixture — modern hashes and randomness only.
const crypto = require("crypto");

function integrityDigest(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function sessionToken() {
  return crypto.randomBytes(32).toString("hex");
}

// Migration target: hybrid ML-KEM key establishment (FIPS 203).
module.exports = { integrityDigest, sessionToken };
