import {getCache} from '@vercel/functions'

// A single regional cache lets separate function instances exchange opaque SDP.
// Clipboard bytes travel exclusively on the browser-to-browser data channel.
export default async function signal(req, res) {
  res.setHeader('Cache-Control','private, no-store')
  if (req.method !== 'POST' || req.headers['content-type'] !== 'application/json') {
    return res.status(405).end()
  }
  const {room, slot, payload} = req.body ?? {}
  if (typeof room !== 'string' || !/^[a-f0-9]{64}$/.test(room) ||
      !['offer','answer'].includes(slot)) return res.status(400).end()
  const cache = getCache()
  const key = 'magpie:v1:'+room+':'+slot
  if (payload === undefined) {
    const value = await cache.get(key)
    return res.status(200).json({payload:value ?? null})
  }
  if (typeof payload !== 'string' || payload.length > 16384 ||
      !/^[A-Za-z0-9+/]{60,}={0,2}$/.test(payload)) return res.status(400).end()
  if (await cache.get(key)) return res.status(409).end()
  await cache.set(key,payload,{ttl:120,name:'Magpie pairing'})
  return res.status(204).end()
}
