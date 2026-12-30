import {generateKeyPairSync, randomBytes, X509Certificate} from 'node:crypto'
import {mkdir, readFile, writeFile, rename} from 'node:fs/promises'
import {join} from 'node:path'
import {homedir} from 'node:os'
import {spawnSync} from 'node:child_process'
import forge from 'node-forge'

const directory = process.platform === 'win32'
  ? join(process.env.LOCALAPPDATA, 'Magpie', 'tls')
  : join(homedir(), '.magpie', 'tls')

// Only the leaf key is retained. Keep it out of process arguments and the project.
function protect(data, operation) {
  if (process.platform !== 'win32') return data
  const command = `
    $ErrorActionPreference='Stop'
    Add-Type -AssemblyName System.Security
    $bytes=[Convert]::FromBase64String([Console]::In.ReadToEnd())
    $result=[Security.Cryptography.ProtectedData]::${operation}($bytes,$null,'CurrentUser')
    [Console]::Write([Convert]::ToBase64String($result))
  `
  const powershell = join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe')
  const result = spawnSync(powershell,['-NoProfile','-NonInteractive','-Command',command],{
    input:data.toString('base64'), encoding:'utf8', windowsHide:true
  })
  if (result.status !== 0 || !result.stdout) throw Error('Windows could not access the Magpie TLS key.')
  return Buffer.from(result.stdout,'base64')
}

function issue(ips) {
  const {pki} = forge
  function identity(name) {
    const keys = generateKeyPairSync('rsa',{
      modulusLength:2048,
      publicKeyEncoding:{type:'spki',format:'pem'},
      privateKeyEncoding:{type:'pkcs8',format:'pem'}
    })
    const cert = pki.createCertificate()
    cert.serialNumber = '01'+randomBytes(16).toString('hex')
    cert.publicKey = pki.publicKeyFromPem(keys.publicKey)
    cert.setSubject([{name:'commonName',value:name}])
    cert.validity.notBefore = new Date(Date.now()-300000)
    cert.validity.notAfter = new Date(Date.now()+365*86400000)
    return {cert,key:keys.privateKey}
  }
  const root = identity('Magpie Wi-Fi '+randomBytes(4).toString('hex'))
  const signer = pki.privateKeyFromPem(root.key)
  root.cert.setIssuer(root.cert.subject.attributes)
  root.cert.setExtensions([
    {name:'basicConstraints',critical:true,cA:true,pathLenConstraint:0},
    {name:'keyUsage',critical:true,keyCertSign:true,cRLSign:true},
    {name:'subjectKeyIdentifier'}
  ])
  root.cert.sign(signer,forge.md.sha256.create())

  const {cert,key} = identity('Magpie Wi-Fi')
  cert.validity.notAfter = root.cert.validity.notAfter
  cert.setIssuer(root.cert.subject.attributes)
  cert.setExtensions([
    {name:'basicConstraints',critical:true,cA:false},
    {name:'keyUsage',critical:true,digitalSignature:true,keyEncipherment:true},
    {name:'extKeyUsage',serverAuth:true},
    {name:'subjectAltName',altNames:ips.map(ip=>({type:7,ip}))},
    {name:'subjectKeyIdentifier'}
  ])
  cert.sign(signer,forge.md.sha256.create())
  return {key,cert:pki.certificateToPem(cert),ca:pki.certificateToPem(root.cert)}
}

export async function certificate(ips) {
  await mkdir(directory,{recursive:true,mode:0o700})
  const path = join(directory,'server.bin')
  let bundle
  try {
    bundle = JSON.parse(protect(await readFile(path),'Unprotect').toString())
    const leaf = new X509Certificate(bundle.cert)
    if (Date.parse(leaf.validTo) <= Date.now() || !ips.every(ip=>leaf.checkIP(ip))) bundle=null
  } catch (error) {
    if (error.code !== 'ENOENT') throw error
  }
  if (!bundle) {
    bundle = issue(ips)
    const temporary = path+'.'+randomBytes(8).toString('hex')
    await writeFile(temporary,protect(Buffer.from(JSON.stringify(bundle)),'Protect'),{mode:0o600,flag:'wx'})
    await rename(temporary,path)
  }
  const root = new X509Certificate(bundle.ca)
  const publicPath = join(directory,'Magpie.cer')
  await writeFile(publicPath,root.raw)
  console.log('Phone certificate:',publicPath)
  console.log('SHA-256:',root.fingerprint256)
  return {key:bundle.key,cert:bundle.cert,root}
}
