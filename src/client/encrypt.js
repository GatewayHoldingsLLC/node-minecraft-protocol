'use strict'

const crypto = require('crypto')
const debug = require('debug')('minecraft-protocol')
const yggdrasil = require('yggdrasil')
const { concat } = require('../transforms/binaryStream')

module.exports = function (client, options) {
  const yggdrasilServer = yggdrasil.server({ agent: options.agent, host: options.sessionServer || 'https://sessionserver.mojang.com' })
  client.once('encryption_begin', onEncryptionKeyRequest)

  function onEncryptionKeyRequest (packet) {
    if (options.protocolVersion >= 778) return onKeyExchange26(client, options, packet)
    crypto.randomBytes(16, gotSharedSecret)

    function gotSharedSecret (err, sharedSecret) {
      if (err) {
        debug(err)
        client.emit('error', err)
        client.end('encryptionSecretError')
        return
      }
      if (options.haveCredentials) {
        joinServerRequest(onJoinServerResponse)
      } else {
        if (packet.serverId !== '-') {
          debug('This server appears to be an online server and you are providing no password, the authentication will probably fail')
        }
        sendEncryptionKeyResponse()
      }

      function onJoinServerResponse (err) {
        if (err) {
          client.emit('error', err)
          client.end('encryptionLoginError')
        } else {
          sendEncryptionKeyResponse()
        }
      }

      function joinServerRequest (cb) {
        yggdrasilServer.join(options.accessToken, client.session.selectedProfile.id,
          packet.serverId, sharedSecret, packet.publicKey, cb)
      }

      function sendEncryptionKeyResponse () {
        const mcData = require('minecraft-data')(client.version)

        const pubKey = mcPubKeyToPem(packet.publicKey)
        const encryptedSharedSecretBuffer = crypto.publicEncrypt({ key: pubKey, padding: crypto.constants.RSA_PKCS1_PADDING }, sharedSecret)
        const encryptedVerifyTokenBuffer = crypto.publicEncrypt({ key: pubKey, padding: crypto.constants.RSA_PKCS1_PADDING }, packet.verifyToken)

        if (mcData.supportFeature('signatureEncryption')) {
          const salt = BigInt(Date.now())
          client.write('encryption_begin', {
            sharedSecret: encryptedSharedSecretBuffer,
            hasVerifyToken: client.profileKeys == null,
            crypto: client.profileKeys
              ? {
                  salt,
                  messageSignature: crypto.sign('sha256WithRSAEncryption',
                    concat('buffer', packet.verifyToken, 'i64', salt), client.profileKeys.private)
                }
              : {
                  verifyToken: encryptedVerifyTokenBuffer
                }
          })
        } else {
          client.write('encryption_begin', {
            sharedSecret: encryptedSharedSecretBuffer,
            verifyToken: encryptedVerifyTokenBuffer
          })
        }
        client.setEncryption(sharedSecret)
      }
    }
  }
}

// 26.4+ (protocol 778): X25519 key exchange (sessionKeys.js). The client answers with its key and the integrity
// digest; the server checks the session, then sends apply_options in the clear: the client decrypts what follows,
// answers options_applied in the clear and encrypts from then on (ClientHandshakePacketListenerImpl).
function onKeyExchange26 (client, options, packet) {
  const { generate, derive } = require('./sessionKeys')
  const own = generate()
  const name = client.username || options.username
  const k = derive({ own: own.privateKey, a: { name: packet.serverId, key: packet.publicKey }, b: { name, key: own.der }, protocol: options.protocolVersion, salt: packet.salt, authenticate: packet.shouldAuthenticate })
  const answer = () => {
    client.once('apply_options', (p) => {
      if (p.options & 1) {
        client.decipher = crypto.createDecipheriv('aes-128-cfb8', k.aToB, k.s2c)
        client.decipher.on('error', (err) => client.emit('error', err))
        client.socket.unpipe(client.splitter)
        client.socket.pipe(client.decipher).pipe(client.splitter)
      }
      // options_applied goes out in the clear: switch the outbound cipher once its frame reached the socket.
      if (p.options & 1) {
        client.framer.once('data', () => setImmediate(() => {
          client.cipher = crypto.createCipheriv('aes-128-cfb8', k.bToA, k.c2s)
          client.cipher.on('error', (err) => client.emit('error', err))
          client.framer.unpipe(client.socket)
          client.framer.pipe(client.cipher).pipe(client.socket)
        }))
      }
      client.write('options_applied', {})
    })
    client.write('encryption_begin', { publicKey: own.der, signature: k.digest })
  }
  if (packet.shouldAuthenticate && options.haveCredentials) {
    const host = options.sessionServer || 'https://sessionserver.mojang.com'
    fetch(`${host}/session/minecraft/join`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ accessToken: options.accessToken, selectedProfile: client.session.selectedProfile.id, serverId: k.hash })
    }).then((r) => {
      if (r.status >= 300) throw new Error(`session join: HTTP ${r.status}`)
      answer()
    }).catch((err) => { client.emit('error', err); client.end('encryptionLoginError') })
    return
  }
  answer()
}

function mcPubKeyToPem (mcPubKeyBuffer) {
  let pem = '-----BEGIN PUBLIC KEY-----\n'
  let base64PubKey = mcPubKeyBuffer.toString('base64')
  const maxLineLength = 64
  while (base64PubKey.length > 0) {
    pem += base64PubKey.substring(0, maxLineLength) + '\n'
    base64PubKey = base64PubKey.substring(maxLineLength)
  }
  pem += '-----END PUBLIC KEY-----\n'
  return pem
}
