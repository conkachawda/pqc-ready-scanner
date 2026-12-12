// Sample vulnerable fixture — intentionally insecure test code.
const crypto = require("crypto");

const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
});

const ecdh = crypto.createECDH("prime256v1");
ecdh.generateKeys();

const legacyHash = crypto.createHash("md5").update("example").digest("hex");
const oldHash = crypto.createHash("sha1").update("example").digest("hex");

module.exports = { publicKey, privateKey, ecdh, legacyHash, oldHash };
