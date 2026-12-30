const owner=location.hostname==='127.0.0.1' && location.protocol==='http:'
if(!owner && location.protocol!=='https:')throw Error('Magpie requires HTTPS on the network.')

function startPairing(){
  if(owner)$('main').insertAdjacentHTML('afterbegin',`
    <section id="pairing" hidden>
      <img alt="Scan to pair">
      <div>
        <h2>Connect your phone</h2>
        <p>Once your phone trusts this laptop’s certificate, scan the code on the same Wi-Fi. It refreshes every two minutes.</p>
        <details>
          <summary>Set up phone trust</summary>
          <p><a href="/Magpie.cer" download>Save Magpie.cer</a> on this laptop. Transfer it by USB or another trusted method. Install it as a trusted CA on your phone.</p>
          <p>Check the SHA-256 fingerprint before trusting it. If the browser shows a warning, stop and check the certificate.</p>
          <code id="fingerprint"></code>
          <p>If your laptop’s address changes or the certificate expires, remove the old certificate and repeat setup.</p>
        </details>
        <select aria-label="Network"></select>
      </div>
    </section>`)
  const socket=new WebSocket((owner?'ws://':'wss://')+location.host+'/pair')
  socket.binaryType='arraybuffer'
  socket.onopen=()=>{
    if(owner)return socket.send('magpie-v2')
    const parts=invitation.split('.')
    invitation=''
    if(parts.length!==2 || !/^[a-f0-9]{48}$/.test(parts[0]) || !/^[a-f0-9]{64}$/.test(parts[1]))return socket.close()
    channel=createChannel(Uint8Array.from(parts[1].match(/../g),part=>parseInt(part,16)),false)
    socket.send(parts[0])
  }
  socket.onclose=e=>{
    resetChannel()
    state('Offline')
    if(e.code===4004){
      $('#error').textContent='Encryption check failed. Reload the laptop page and scan a fresh code.'
      return
    }
    $('#error').textContent=e.code===4001 && owner?'Magpie is already open. Use the first laptop tab.':
      owner?'Session ended. Reload to pair again.':'Session ended. Scan a fresh laptop code to reconnect.'
  }

  socket.onmessage=({data})=>{
    if(data==='paired')return beginVerification()
    if(owner && typeof data==='string')return showPairing(JSON.parse(data))
    handlePacket(data)
  }
  return socket
}

function showPairing({addresses,code,fingerprint}){
  resetChannel()
  state('Waiting')
  if(!addresses.length){
    $('#error').textContent='Connect the laptop to Wi-Fi and restart Magpie.'
    return
  }
  const key=nacl.randomBytes(32)
  channel=createChannel(key,true)
  $('#fingerprint').textContent=fingerprint
  const select=$('#pairing select')
  const previous=select.value
  select.replaceChildren(...addresses.map(address=>new Option(address,address)))
  if(addresses.includes(previous))select.value=previous
  select.hidden=addresses.length===1
  select.onchange=()=>{
    const qr=qrcode(0,'M')
    const secret=Array.from(key,b=>b.toString(16).padStart(2,'0')).join('')
    qr.addData('https://'+select.value+'/#'+code+'.'+secret)
    qr.make()
    $('#pairing img').src=qr.createDataURL(5,20)
  }
  select.onchange()
  $('#pairing').hidden=false
}
