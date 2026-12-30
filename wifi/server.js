import {createServer as httpServer} from 'node:http'
import {createServer as httpsServer} from 'node:https'
import {once} from 'node:events'
import {certificate} from './certificate.js'
import {networkInterfaces} from 'node:os'
import {randomBytes} from 'node:crypto'
import {readFile} from 'node:fs/promises'
import {spawn} from 'node:child_process'
import {WebSocketServer, WebSocket} from 'ws'

const port = 47831
const local = '127.0.0.1:'+port
const ips = Object.entries(networkInterfaces())
  .sort(([a],[b])=>Number(/wi-?fi/i.test(b))-Number(/wi-?fi/i.test(a)))
  .flatMap(([,entries])=>entries)
  .filter(entry=>entry.family==='IPv4' && !entry.internal)
  .map(entry=>entry.address)
  .filter(ip=>/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip))
const addresses = [...new Set(ips)].map(ip=>ip+':'+port)
const read = name=>readFile(new URL(name,import.meta.url),'utf8')
const client = (await Promise.all([
  read('../node_modules/tweetnacl/nacl-fast.min.js'),
  read('../node_modules/qrcode-generator/qrcode.js'),
  read('channel.js'),
  read('local.js'),
  read('client.js')
])).join('\n;\n')
const page = (await read('index.html'))
  .replace('/*styles*/',await read('style.css')+'\n'+await read('wifi.css'))
  .replace('/*client*/',()=>client)

let tls
function validHost(req){
  const ip=req.socket.localAddress
  return req.headers.host===ip+':'+port && (req.socket.encrypted
    ? addresses.includes(req.headers.host)
    : ip==='127.0.0.1' && req.socket.remoteAddress===ip)
}
function serve(req,res){
  if(req.method!=='GET' || !validHost(req)){
    res.writeHead(404).end()
    return
  }
  if(req.url==='/Magpie.cer' && !req.socket.encrypted && tls){
    res.writeHead(200,{
      'Content-Type':'application/pkix-cert',
      'Content-Disposition':'attachment; filename="Magpie.cer"',
      'Cache-Control':'no-store'
    })
    res.end(tls.root.raw)
    return
  }
  if(req.url!=='/')return res.writeHead(404).end()
  const nonce=randomBytes(18).toString('base64')
  const transport=req.socket.encrypted?'wss':'ws'
  res.writeHead(200,{
    'Content-Type':'text/html;charset=utf-8','Cache-Control':'no-store',
    'Referrer-Policy':'no-referrer',
    'X-Content-Type-Options':'nosniff',
    'Cross-Origin-Resource-Policy':'same-origin',
    'Content-Security-Policy':`default-src 'none'; connect-src ${transport}://${req.headers.host}; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; img-src data: blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`
  })
  res.end(page.replace('<script>',`<script nonce="${nonce}">`).replace('<style>',`<style nonce="${nonce}">`))
}
// Allow the existing file and metadata limits plus a nonce and authentication tag.
const sockets = new WebSocketServer({noServer:true,maxPayload:10004096+40})
let laptop, phone, code, expiry

function invite(){
  clearTimeout(expiry)
  code=randomBytes(24).toString('hex')
  laptop.send(JSON.stringify({addresses,code,fingerprint:tls?.root.fingerprint256}))
  expiry=setTimeout(invite,120000)
}

function upgrade(req,socket,head){
  const host=req.headers.host
  const owner=!req.socket.encrypted
  const origin=(owner?'http://':'https://')+host
  if(!validHost(req) || req.url!=='/pair' || req.headers.origin!==origin || (!owner && (!code || phone))){
    socket.destroy()
    return
  }
  sockets.handleUpgrade(req,socket,head,ws=>{
    ws.alive=true
    ws.on('pong',()=>ws.alive=true)
    ws.on('error',()=>ws.terminate())
    const timeout=setTimeout(()=>ws.terminate(),5000)
    ws.once('message',(value,binary)=>{
      clearTimeout(timeout)
      if(binary || (owner ? laptop || value.toString()!=='magpie-v2' : (!laptop || phone || !code || value.toString()!==code))){
        ws.close(4001)
        return
      }
      if(owner){
        laptop=ws
        invite()
      }else{
        phone=ws
        clearTimeout(expiry)
        code=null
        laptop.send('paired')
        phone.send('paired')
      }
      ws.on('message',(data,isBinary)=>{
        const peer=owner?phone:laptop
        if(!peer || peer.readyState!==WebSocket.OPEN || !isBinary || data.length<41){
          ws.close(4002)
          return
        }
        if(peer.bufferedAmount>20000000) return ws.close(4003)
        peer.send(data,{binary:isBinary})
      })
    })
    ws.on('close',()=>{
      clearTimeout(timeout)
      if(ws===laptop){
        clearTimeout(expiry)
        laptop=null
        code=null
        phone?.close()
        phone=null
      }else if(ws===phone){
        phone=null
        if(laptop)invite()
      }
    })
  })
}
setInterval(()=>{
  for(const ws of sockets.clients){
    if(!ws.alive)ws.terminate()
    else { ws.alive=false;ws.ping() }
  }
},10000).unref()
async function listen(server,ip){
  server.on('upgrade',upgrade)
  server.listen(port,ip)
  await once(server,'listening')
}
try{
  await listen(httpServer(serve),'127.0.0.1')
  if(ips.length){
    tls=await certificate(ips)
    for(const ip of new Set(ips)){
      await listen(httpsServer({cert:tls.cert,key:tls.key,minVersion:'TLSv1.2'},serve),ip)
    }
  }
  const url='http://'+local
  console.log('Magpie Wi-Fi     '+url+'\nKeep this window open while transferring. Press Ctrl+C to stop.')
  if(process.argv.includes('--open') && process.platform==='win32')spawn('explorer.exe',[url])
}catch(error){
  console.error(error.code==='EADDRINUSE'?'Port '+port+' is busy. Close the previous Magpie window before restarting.':error.message)
  process.exit(1)
}
