const crypto = require('crypto');
const forge = require('node-forge');
const { NodeRSA } = require('node-rsa');

// Create a classical RSA signature
const sign = crypto.createSign('RSA-SHA256');
sign.update('data to sign');
const signature = sign.sign(privateKeyPKCS, 'base64');

// forge-based RSA key generation
const forgeRsa = forge.pki.rsa.generateKeyPair({ bits: 2048 });

// node-rsa wrapper
const key = new NodeRSA({ b: 2048 });

module.exports = { sign, forgeRsa, key };
