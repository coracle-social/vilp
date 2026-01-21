import { Context, Hono } from "hono"
import { serve } from '@hono/node-server'
import { cors } from "hono/cors"
import { HTTPException } from "hono/http-exception"
import { randomId } from '@welshman/lib'
import type {Filter, SignedEvent} from '@welshman/util'
import {verifyEvent, normalizeRelayUrl} from '@welshman/util'
import { Socket, SocketEvent, SocketStatus, isRelayOk, isRelayClosed, isRelayEose, isRelayEvent, isRelayAuth } from '@welshman/net'

const app = new Hono()
const eoseTimeout = 3000
const sockets = new Map<string, Socket>()

app.use("/*", cors({origin: "*"}))

app.onError((error, c) => {
  if (error instanceof HTTPException) {
    return c.json({ ok: false, message: error.message }, error.status)
  }

  console.error(error)

  return c.json({ ok: false, message: "Internal server error" }, 500)
})

app.post("/req", async (context: Context): Promise<Response> => {
  const { reqid, pubkey, relay, filters, authEvent } = await retrieveReqParams(context)
  const socketKey = reqid + pubkey + relay
  const socket = authEvent
    ? sockets.get(socketKey)
    : new Socket(normalizeRelayUrl(relay))

  if (!socket) {
    return context.json({ok: false, message: "no active connection for this request"})
  }

  const events: SignedEvent[] = []
  let challenge = ""

  const res = await new Promise(resolve => {
    setTimeout(() => resolve({ok: false, message: "timed out"}), 5000)

    socket.on(SocketEvent.Receive, msg => {
      if (msg[0] === 'NOTICE' && msg[1]?.toLowerCase().startsWith('error:')) {
        resolve({ok: false, message: msg[1]})
      }

      if (isRelayAuth(msg)) {
        challenge = msg[1]
      }

      if (isRelayOk(msg)) {
        const [_, id, ok, message] = msg

        if (!ok) {
          resolve({ok, message})
        } else if (id === authEvent?.id) {
          socket.send(['REQ', reqid, ...filters])
        }
      }

      if (isRelayClosed(msg)) {
        const [_, id, message] = msg

        if (id === reqid) {
          resolve({ok: false, message})
        }
      }

      if (isRelayEose(msg)) {
        const [_, id] = msg

        if (id === reqid) {
          resolve({ok: true, events})
        }
      }

      if (isRelayEvent(msg)) {
        const [_, id, event] = msg

        if (id === reqid && verifyEvent(event)) {
          events.push(event)
        }
      }
    })

    socket.on(SocketEvent.Status, status => {
      if (status === SocketStatus.Open) {
        socket.send(['REQ', reqid, ...filters])
      }

      if (status === SocketStatus.Closed || status === SocketStatus.Error) {
        resolve({ok: false, message: "socket closed"})
      }
    })

    if (authEvent) {
      socket.send(['AUTH', authEvent])
    } else {
      socket.attemptToOpen()
    }
  })

  if (res.message?.startsWith('auth-required:')) {
    res.challenge = challenge
    sockets.set(socketKey, socket)
    socket.removeAllListeners()

    setTimeout(() => {
      sockets.delete(socketKey)
      socket.cleanup()
    }, 30_000)
  } else {
    socket.cleanup()
  }

  return context.json(res, res.ok ? 200 : 400)
})

type Params = {
  reqid: string
  relay: string
  pubkey: string
  filters: Filter[]
  authEvent?: SignedEvent
}

async function retrieveReqParams(context: Context) {
  let params: Partial<Params>
  try {
    params = await context.req.json()
  } catch (error) {
    throw new HTTPException(400, { ok: false, message: "Invalid JSON in request body" })
  }

  if (!params.reqid) {
    throw new HTTPException(400, { ok: false, message: "Missing required parameter: reqid" })
  }

  if (!params.pubkey) {
    throw new HTTPException(400, { ok: false, message: "Missing required parameter: pubkey" })
  }

  if (!params.relay) {
    throw new HTTPException(400, { ok: false, message: "Missing required parameter: relay" })
  }

  if (!params.filters || params.filters.length === 0) {
    throw new HTTPException(400, { ok: false, message: "Missing required parameter: filters (must be a non-empty array)" })
  }

  if (params.authEvent && !verifyEvent(params.authEvent)) {
    throw new HTTPException(400, { ok: false, message: "Invalid authEvent: event signature verification failed" })
  }

  if (params.authEvent && params.authEvent.pubkey !== params.pubkey) {
    throw new HTTPException(400, { ok: false, message: "Invalid authEvent: event pubkey does not match request pubkey" })
  }

  return params as Params
}

const port = process.env.PORT || 3000

serve({
  fetch: app.fetch,
  port: Number(port),
})

console.log(`Server running at http://localhost:${port}`)
