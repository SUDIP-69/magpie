import {mkdir, readFile, writeFile} from 'node:fs/promises'

const read = path => readFile(path, 'utf8')
const html = (await read('wifi/index.html'))
  .replace('<style>/*styles*/</style>', '<link rel="stylesheet" href="/style.css">')
  .replace('<script>/*client*/</script>', '<script src="/app.js"></script>')
  .replace('Magpie · Private clipboard', 'Magpie · Direct transfer')

const scripts = await Promise.all([
  'node_modules/tweetnacl/nacl-fast.min.js',
  'node_modules/qrcode-generator/qrcode.js',
  'wifi/channel.js',
  'wifi/peer.js',
  'wifi/client.js'
].map(read))
const styles = await Promise.all(['wifi/style.css','wifi/wifi.css'].map(read))
await mkdir('dist',{recursive:true})
await Promise.all([
  writeFile('dist/index.html',html),
  writeFile('dist/style.css',styles.join('\n')),
  writeFile('dist/app.js',scripts.join('\n;\n'))
])
