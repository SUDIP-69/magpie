// One fresh key per invitation. The relay only receives the separate routing token.
function createChannel(key, owner) {
  const prefix = nacl.randomBytes(16)
  const direction = owner ? 1 : 0
  let peerPrefix
  let sent = 0
  let received = 0
  let destroyed = false

  // A random stream ID, direction byte and ordered counter form each 24-byte nonce.
  prefix[0] = (prefix[0] & 254) | direction
  function seal(bytes) {
    if (destroyed || sent >= 2 ** 32) throw Error('Session expired')
    const packet = new Uint8Array(24 + 16 + bytes.length)
    packet.set(prefix)
    new DataView(packet.buffer).setUint32(20, sent++)
    packet.set(nacl.secretbox(bytes, packet.subarray(0, 24), key), 24)
    return packet
  }

  function open(buffer) {
    if (destroyed || buffer.byteLength < 41) throw Error('Invalid packet')
    const nonce = new Uint8Array(buffer, 0, 24)
    const stream = nonce.slice(0, 16)
    const view = new DataView(buffer)
    if ((stream[0] & 1) === direction || view.getUint32(16) !== 0 ||
        view.getUint32(20) !== received || (peerPrefix && !nacl.verify(peerPrefix, stream))) {
      throw Error('Unexpected message sequence')
    }
    const clear = nacl.secretbox.open(new Uint8Array(buffer, 24), nonce, key)
    if (!clear) throw Error('Authentication failed')
    peerPrefix = stream
    received++
    return clear
  }

  return {
    seal, open,
    // Each peer proves possession of the key by returning the other's fresh stream ID.
    hello: () => seal(Uint8Array.of(1)),
    proof: () => seal(peerPrefix),
    verifies: bytes => nacl.verify(bytes, prefix),
    destroy() {
      destroyed = true
      key.fill(0)
    }
  }
}
