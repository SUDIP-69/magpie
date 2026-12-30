const $ = selector => document.querySelector(selector)
const icons = {
  lock:'M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 15v2',
  moon:'M20 14A9 9 0 0 1 10 3a9 9 0 1 0 10 11Z',
  sun:'M17 12a5 5 0 1 1-10 0 5 5 0 0 1 10 0M12 1v2m0 18v2M1 12h2m18 0h2M4 4l2 2m12 12 2 2M4 20l2-2M18 6l2-2',
  upload:'M12 16V3m-5 5 5-5 5 5M4 15v5h16v-5',
  download:'M12 3v13m-5-5 5 5 5-5M4 16v5h16v-5',
  text:'M4 7V4h16v3M12 4v16m-4 0h8',
  trash:'M3 6h18M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7m4-7v7',
  clock:'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0M12 7v5l3 2',
  copy:'M9 9h12v12H9zM15 6V3H3v12h3'
}
function icon(name) {
  return '<svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="'+icons[name]+'"/></svg>'
}
document.querySelectorAll('i').forEach(el=>el.innerHTML=icon(el.dataset.icon))
function theme(dark) {
  document.documentElement.classList.toggle('dark',dark)
  $('#theme').innerHTML=icon(dark?'sun':'moon')
  $('#theme').ariaLabel=dark?'Use light mode':'Use dark mode'
}
theme((localStorage.theme || (matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light'))==='dark')
$('#theme').onclick=()=>{
  const dark=!document.documentElement.classList.contains('dark')
  theme(dark)
  localStorage.theme=dark?'dark':'light'
}
if(/Mac/.test(navigator.platform)) $('#mod').textContent='Cmd'
let timer
function notify(text) {
  clearTimeout(timer)
  $('#notice').textContent=text
  $('#notice').hidden=false
  timer=setTimeout(()=>$('#notice').hidden=true,4500)
}

let invitation=location.hash.slice(1)
history.replaceState(null,'','/')
const statusLabel=$('.private')
const items=[]
let connected=false
const pending=new Map()
const lifetime=15*60000
document.title='Magpie · Direct transfer'
$('.bar h2').textContent='Inbox'
$('h1').textContent='Paste or drop to send'
$('h3').textContent='Your inbox is empty'
$('#empty p').textContent='Items sent from your other device will appear here.'
$('footer').textContent='Cleared after copy, download or 15 minutes. Closing this tab clears its inbox.'
$('#type').textContent='Send text'
$('#choose').textContent='Send files'
statusLabel.insertAdjacentHTML('afterend','<button id="end" hidden>End</button>')
function state(label,ready=false){
  connected=ready
  statusLabel.textContent=label
  $('#choose').disabled=$('#type').disabled=!ready
  $('#end').hidden=!ready
  if(owner)$('#pairing').hidden=true
  if(!ready){
    for(const transfer of pending.values())transfer.reject(Error('Transfer interrupted. Check the receiving device.'))
    pending.clear()
  }
}
let channel, handshakeTimer, awaitingProof=false
function resetChannel(){
  clearTimeout(handshakeTimer)
  channel?.destroy()
  channel=null
  awaitingProof=false
  if(owner){
    $('#pairing img').removeAttribute('src')
    const select=$('#pairing select')
    if(select)select.onchange=null
  }
}
const types=['text/plain','image/png','image/jpeg','image/gif','image/webp','image/avif','image/bmp','application/pdf']
const decoder=new TextDecoder()
function beginVerification(){
  state('Verifying…')
  if(owner){
    $('#pairing img').removeAttribute('src')
    const select=$('#pairing select')
    if(select)select.onchange=null
  }
  handshakeTimer=setTimeout(()=>socket.close(4004),10000)
  socket.send(channel.hello())
}
function handlePacket(frame){
  try{
    const bytes=channel.open(frame)
    if(!connected){
      if(!awaitingProof && bytes.length===1 && bytes[0]===1){
        awaitingProof=true
        socket.send(channel.proof())
        return
      }
      if(!awaitingProof || !channel.verifies(bytes))throw Error()
      clearTimeout(handshakeTimer)
      state('Encrypted',true)
      statusLabel.insertAdjacentHTML('afterbegin',icon('lock'))
      return
    }
    if(bytes.length===36 && bytes[0]===97){
      const ack=decoder.decode(bytes)
      if(!/^ack:[a-f0-9]{32}$/.test(ack))throw Error()
      pending.get(ack.slice(4))?.resolve()
      return
    }
    receiveItem(bytes.slice().buffer)
  }catch{
    resetChannel()
    state('Offline')
    socket.close(4004)
  }
}
function receiveItem(data){
    const length=new DataView(data).getUint32(0)
    if(length>4092)throw Error()
    const {type,name,id}=JSON.parse(decoder.decode(new Uint8Array(data,4,length)))
    const bytes=new Uint8Array(data,4+length)
    if(!types.includes(type)||typeof name!=='string'||!/^[a-f0-9]{32}$/.test(id)||!bytes.length||bytes.length>10000000)throw Error()
    if(items.length>=100 || items.reduce((sum,item)=>sum+item.size,0)+bytes.length>100000000){
      notify('Inbox full. Clear some items to receive more.')
      return
    }
    const blob=new Blob([bytes],{type})
    const text=type==='text/plain'?decoder.decode(bytes):''
    const url=type.startsWith('image/')?URL.createObjectURL(blob):null
    items.unshift({type,name,id,blob,text,url,size:blob.size,expires:Date.now()+lifetime})
    render()
    socket.send(channel.seal(new TextEncoder().encode('ack:'+id)))
}
async function send(file){
  if(!connected)throw Error('Pair both devices first.')
  if(file.size>10000000)throw Error('Too large. The limit is 10 MB per item.')
  if(!file.size || !types.includes(file.type))throw Error('Choose nonempty plain text, a supported image or a PDF.')
  const id=Array.from(crypto.getRandomValues(new Uint8Array(16)),v=>v.toString(16).padStart(2,'0')).join('')
  const metadata=new TextEncoder().encode(JSON.stringify({type:file.type,name:file.name||'',id}))
  const length=new DataView(new ArrayBuffer(4))
  length.setUint32(0,metadata.length)
  const session=channel
  const content=await new Blob([length,metadata,file]).arrayBuffer()
  if(!connected || channel!==session)throw Error('Pairing changed. Send the item again.')
  const packet=session.seal(new Uint8Array(content))
  let timeout
  return new Promise((resolve,reject)=>{
    pending.set(id,{resolve,reject})
    timeout=setTimeout(()=>reject(Error('Delivery unconfirmed. Check the other inbox.')),30000)
    socket.send(packet)
  }).finally(()=>{
    pending.delete(id)
    clearTimeout(timeout)
  })
}
async function add(files){
  notify('Sending…')
  try{
    for(const file of files)await send(file)
    notify('Delivered')
    return true
  }catch(e){
    notify(e.message)
    return false
  }
}
function remove(ids){
  for(let i=items.length-1;i>=0;i--){
    if(!ids.includes(items[i].id))continue
    const [item]=items.splice(i,1)
    if(item.url)URL.revokeObjectURL(item.url)
  }
  render()
}
function render(){
  $('#items').replaceChildren(...items.map(row))
  $('#count').textContent=items.length
  $('#empty').hidden=!!items.length
  $('#clear').disabled=!items.length
  tick()
}
function tick(){
  for(const el of document.querySelectorAll('time')){
    el.textContent=Math.ceil((Number(el.dataset.end)-Date.now())/60000)+'m left'
  }
}
function expire(){
  const expired=items.filter(item=>item.expires<=Date.now())
  if(expired.length)remove(expired.map(item=>item.id))
  else tick()
}
setInterval(expire,1000)
document.addEventListener('visibilitychange',expire)
function end(){
  resetChannel()
  socket.close()
  remove(items.map(i=>i.id))
  input.value=''
  panel.close()
  state('Offline')
}
$('#end').onclick=end
window.addEventListener('pagehide',end)

function copyPlain(text){
  if(navigator.clipboard)return navigator.clipboard.writeText(text)
  const field=document.createElement('textarea')
  field.value=text
  document.body.append(field)
  try{
    field.select()
    if(!document.execCommand('copy'))throw Error()
  }finally{field.remove()}
}
function size(n){
  if(n<1000)return n+' B'
  return n<1e6?(n/1000).toFixed(1)+' KB':(n/1e6).toFixed(1)+' MB'
}
function row(item){
  const article=document.createElement('article')
  const text=item.type==='text/plain'
  const pdf=item.type==='application/pdf'
  const name=item.name

  article.innerHTML='<div class="tile"></div><div class="info"><div class="title"></div><div class="meta"><span></span>'+icon('clock')+'<time></time></div></div>'
  article.querySelector('.title').textContent=text?item.text:name
  article.querySelector('time').dataset.end=item.expires
  article.querySelector('span').textContent=text?'':size(item.size)+' · '
  const tile=article.firstChild
  if(pdf || text) tile.textContent=pdf?'PDF':'Aa'
  else{
    const img=new Image()
    img.alt='Image'
    img.loading='lazy'
    img.src=item.url
    tile.replaceWith(img)
  }
  function action(key,label,fn){
    const button=document.createElement('button')
    button.title=button.ariaLabel=label
    button.innerHTML=icon(key)
    button.onclick=async()=>{
      button.disabled=true
      try{await fn()}catch(e){notify(e.message)}finally{button.disabled=false}
    }
    article.append(button)
  }

  if(text || (!pdf && window.ClipboardItem && navigator.clipboard?.write)){
    action('copy',text?'Copy text':'Copy image',async()=>{
      try{
        if(text)await copyPlain(item.text)
        else await navigator.clipboard.write([new ClipboardItem({'image/png':toPNG(item.blob)})])
      }catch{throw Error('Copy blocked. Your item is still in the inbox.')}
      remove([item.id])
      notify('Copied and cleared')
    })
  }
  if(!text) action('download','Download '+(pdf?'PDF':'image'),async()=>{
    if(window.showSaveFilePicker){
      try{
        const handle=await showSaveFilePicker({suggestedName:name})
        const writer=await handle.createWritable()
        await writer.write(item.blob)
        await writer.close()
      }catch(e){
        if(e.name==='AbortError')return
        throw Error('Save failed. Your item is still in the inbox.')
      }
    }else{
      const link=document.createElement('a')
      link.href=URL.createObjectURL(item.blob)
      link.download=name
      link.click()
      const url=link.href
      setTimeout(()=>URL.revokeObjectURL(url),30000)
    }
    remove([item.id])
    notify(window.showSaveFilePicker?'Saved and cleared':'Download requested. Inbox item cleared.')
  })
  action('trash','Delete '+(text?'text':pdf?'PDF':'image'),()=>remove([item.id]))
  return article
}
async function toPNG(blob){
  if(blob.type==='image/png')return blob
  const img=await createImageBitmap(blob)
  const canvas=document.createElement('canvas')
  canvas.width=img.width
  canvas.height=img.height
  canvas.getContext('2d').drawImage(img,0,0)
  img.close()
  return new Promise(resolve=>canvas.toBlob(resolve))
}
const asText=value=>new Blob([value],{type:'text/plain'})
const panel=$('#panel'), input=$('textarea'), submit=$('[value=ok]')
let selected
function openPanel(clear){
  selected=clear?items.map(i=>i.id):null
  $('dialog h2').textContent=clear?'Clear your inbox?':'Send text'
  $('dialog p').textContent=clear?'This removes the listed items from this tab.':''
  input.hidden=clear
  if(clear)input.value=''
  submit.className=clear?'danger':'primary'
  submit.textContent=clear?'Clear all':'Send text'
  submit.disabled=!clear&&!input.value.trim()
  panel.showModal()
  if(!clear)input.focus()
}
$('#type').onclick=()=>openPanel(false)
$('#clear').onclick=()=>openPanel(true)
input.oninput=()=>submit.disabled=!input.value.trim()
$('form').onsubmit=async e=>{
  if(e.submitter!==submit)return
  e.preventDefault()
  submit.disabled=true
  input.readOnly=true
  try{
    if(selected)await remove(selected)
    else{
      const blob=asText(input.value)
      if(blob.size>10000000)throw Error('Too large. The limit is 10 MB per item.')
      if(!await add([blob]))throw Error($('#notice').textContent)
      input.value=''
    }
    panel.close()
  }catch(err){$('dialog p').textContent=err.message}
  finally{submit.disabled=false;input.readOnly=false}
}
$('#choose').onclick=()=>$('#files').click()
$('#files').onchange=e=>{
  add([...e.target.files])
  e.target.value=''
}
function receive(e,data){
  if(!connected){e.preventDefault();notify('Pair both devices first.');return}
  const files=[...data.files]
  if(panel.open && !files.length)return
  e.preventDefault()
  const text=data.getData('text/plain')
  if(files.length)add(files)
  else if(text.trim())add([asText(text)])
}
window.addEventListener('paste',e=>receive(e,e.clipboardData))
window.ondragover=e=>{e.preventDefault();document.body.classList.add('drag')}
window.ondragleave=e=>{if(!e.relatedTarget)document.body.classList.remove('drag')}
window.ondrop=e=>{
  document.body.classList.remove('drag')
  receive(e,e.dataTransfer)
}

const socket=startPairing()
state('Connecting…')
render()
