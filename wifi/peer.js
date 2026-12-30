const owner = !location.hash
const maxPacket = 10000000 + 4096 + 40
const chunkSize = 16384

// WebRTC delivers messages in order. Keep each message small enough for
// mobile browsers and stop writing when SCTP has a backlog.
function packetStream(dataChannel, fail) {
  let incoming
  let offset = 0
  const queue = []
  let queuedBytes = 0

  function flush() {
    while (queue.length && dataChannel.bufferedAmount < 512 * 1024) {
      const first = queue[0]
      const chunk = first.subarray(0, chunkSize)
      dataChannel.send(chunk)
      queuedBytes -= chunk.length
      if (first.length === chunk.length) queue.shift()
      else queue[0] = first.subarray(chunk.length)
    }
  }

  dataChannel.binaryType = 'arraybuffer'
  dataChannel.bufferedAmountLowThreshold = 128 * 1024
  dataChannel.onbufferedamountlow = () => {
    try { flush() } catch { fail() }
  }
  dataChannel.onmessage = ({data}) => {
    if (!(data instanceof ArrayBuffer) || !data.byteLength || data.byteLength > chunkSize) return fail()
    let chunk = new Uint8Array(data)
    if (!incoming) {
      if (chunk.length <= 4) return fail()
      const size = new DataView(data).getUint32(0)
      if (size < 41 || size > maxPacket) return fail()
      incoming = new Uint8Array(size)
      chunk = chunk.subarray(4)
    }
    if (chunk.length > incoming.length - offset) return fail()
    incoming.set(chunk, offset)
    offset += chunk.length
    if (offset === incoming.length) {
      const frame = incoming.buffer
      incoming = null
      offset = 0
      handlePacket(frame)
    }
  }
  return packet => {
    if (queuedBytes + packet.length > 3 * maxPacket) throw Error('Transfer queue full.')
    const frame = new Uint8Array(4 + packet.length)
    new DataView(frame.buffer).setUint32(0,packet.length)
    frame.set(packet,4)
    queue.push(frame)
    queuedBytes += frame.length
    flush()
  }
}

const hex = bytes => Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('')
const sleep = ms => new Promise(resolve=>setTimeout(resolve,ms))

// Only encrypted session descriptions go through the Vercel function.
// The random QR secret stays in the URL fragment and the two browsers.
function signaling(secret, signal) {
  const material = nacl.hash(secret)
  const room = hex(material.subarray(0,32))
  const key = material.subarray(32)
  async function request(slot, payload) {
    const response = await fetch('/api/signal',{
      method:'POST', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({room,slot,payload}), signal, credentials:'omit'
    })
    if (response.status === 409) throw Error('This code is in use. Scan a new code.')
    if (!response.ok) throw Error('Pairing service unavailable. Try again.')
    if (!payload) return (await response.json()).payload
  }
  return {
    async publish({type,sdp}) {
      const nonce = nacl.randomBytes(24)
      const plain = new TextEncoder().encode(JSON.stringify({type,sdp}))
      const box = nacl.secretbox(plain,nonce,key)
      await request(type,btoa(String.fromCharCode(...nonce,...box)))
    },
    async wait(type) {
      while (!signal.aborted) {
        const value = await request(type)
        if (value) {
          const bytes = Uint8Array.from(atob(value),c=>c.charCodeAt(0))
          const plain = nacl.secretbox.open(bytes.subarray(24),bytes.subarray(0,24),key)
          if (!plain) throw Error('Pairing verification failed.')
          const description = JSON.parse(decoder.decode(plain))
          if (description.type !== type) throw Error('Unexpected pairing response.')
          return description
        }
        await sleep(owner ? 2000 : 1000)
      }
      throw Error('Pairing stopped.')
    },
    destroy() { material.fill(0) }
  }
}

async function localDescription(peer) {
  await peer.setLocalDescription()
  if (peer.iceGatheringState !== 'complete') {
    await new Promise(resolve=>{
      const timeout = setTimeout(resolve,5000)
      peer.onicegatheringstatechange = () => {
        if (peer.iceGatheringState === 'complete') {
          clearTimeout(timeout)
          resolve()
        }
      }
    })
  }
  return peer.localDescription
}

function startPairing() {
  if (owner) $('main').insertAdjacentHTML('afterbegin',`
    <section id="pairing" hidden>
      <img alt="Scan to pair">
      <div><h2>Connect your phone</h2>
        <p>Scan this code on the same Wi-Fi and keep both tabs open. The code expires in two minutes.</p>
        <p>Text and files travel directly between your devices.</p>
      </div>
    </section>`)
  const abort = new AbortController()
  let peer, stream, exchange, timer
  function stop(message) {
    if (abort.signal.aborted) return
    abort.abort()
    clearTimeout(timer)
    peer?.close()
    exchange?.destroy()
    stream = null
    resetChannel()
    state('Offline')
    $('#error').textContent = message
    const retry = document.createElement('button')
    retry.textContent = 'New pairing code'
    retry.onclick = () => location.reload()
    $('#error').append(retry)
  }
  const failed = () => stop('Direct connection lost. Keep both devices on the same Wi-Fi.')

  async function pair() {
    if (!window.isSecureContext || !window.RTCPeerConnection) throw Error('Use an HTTPS browser with WebRTC support.')
    if (!owner && !/^[a-f0-9]{64}$/.test(invitation)) throw Error('Invalid link. Scan a fresh code.')
    const secret = owner ? nacl.randomBytes(32) : Uint8Array.from(invitation.match(/../g),part=>parseInt(part,16))
    invitation = ''
    channel = createChannel(secret,owner)
    exchange = signaling(secret,abort.signal)
    peer = new RTCPeerConnection({iceServers:[]})
    const data = peer.createDataChannel('Magpie',{ordered:true,negotiated:true,id:0})
    stream = packetStream(data,failed)
    data.onclose = data.onerror = failed
    peer.onconnectionstatechange = () => {
      if (peer.connectionState === 'failed') failed()
    }
    data.onopen = () => {
      clearTimeout(timer)
      exchange.destroy()
      beginVerification()
    }
    if (owner) {
      const qr = qrcode(0,'M')
      qr.addData(location.origin+'/#'+hex(secret))
      qr.make()
      $('#pairing img').src = qr.createDataURL(5,20)
      state('Waiting')
      $('#pairing').hidden = false
      timer = setTimeout(()=>stop('Code expired. Generate a new code to connect.'),120000)
      const offer = await exchange.wait('offer')
      clearTimeout(timer)
      timer = setTimeout(failed,30000)
      state('Connecting…')
      await peer.setRemoteDescription(offer)
      await exchange.publish(await localDescription(peer))
    } else {
      timer = setTimeout(()=>stop('Could not connect. Scan a fresh code on the same Wi-Fi.'),30000)
      await exchange.publish(await localDescription(peer))
      await peer.setRemoteDescription(await exchange.wait('answer'))
    }
  }
  queueMicrotask(()=>pair().catch(error=>stop(error.message)))
  return {
    send(packet) {
      try { stream(packet) } catch (error) { failed(); throw error }
    },
    close(code) {
      stop(code === 4004 ? 'Encryption check failed.' : 'Session ended.')
    }
  }
}
