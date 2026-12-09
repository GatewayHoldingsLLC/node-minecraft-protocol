module.exports = function (client, options) {
  client.once('compress', onCompressionRequest)
  client.on('set_compression', onCompressionRequest)

  function onCompressionRequest (packet) {
    // 26.4+ (protocol 778): set_compression only announces the threshold; login success carries the
    // compression option and the client turns it on after its login_acknowledged (play.js).
    if (options.protocolVersion >= 778 && client.state === 'login') {
      client.pendingCompressionThreshold = packet.threshold
      return
    }
    client.compressionThreshold = packet.threshold
  }
  // TODO: refactor with transforms/compression.js -- enable it here
}
