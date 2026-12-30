// Run the actual inline script against isolated storage, a minimal DOM and
// deferred fetch responses. No browser profile or live endpoint is used.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import vm from 'node:vm'

const [, , scenario, variant] = process.argv
const html = readFileSync('../../prod/new_index.html', 'utf8')
const js = html.match(/<script>([\s\S]*)<\/script>/)[1]
const A = 'sam@example.com', B = 'sam@example.net'
const storage = () => {
  const data = new Map()
  return {
    getItem: k => data.get(k) ?? null,
    setItem: (k, v) => data.set(k, String(v)),
    removeItem: k => data.delete(k),
    clear: () => data.clear()
  }
}
const localStorage = storage(), sessionStorage = storage()
const elements = new Map()
function element(id) {
  if (!elements.has(id)) elements.set(id, {
    value: '', innerHTML: '', textContent: '', dataset: {}, style: {},
    classList: { add(){}, remove(){}, toggle(){} },
    addEventListener(){}, setAttribute(){}, focus(){}, querySelectorAll: () => []
  })
  return elements.get(id)
}
const secret = 'legacy-only-marker', key = 'mail198_apikey'
localStorage.setItem('mail198_theme', 'dark')
if (scenario === 'C01') {
  localStorage.setItem(key, secret)
  sessionStorage.setItem(key, secret)
}
const requests = []
let respond = async () => new Response(null, { status: 401 })
const context = vm.createContext({
  localStorage, sessionStorage, URL, URLSearchParams, AbortController, Headers,
  console, document: { getElementById: element, querySelectorAll: () => [],
    documentElement: element('html'), body: element('body'), addEventListener(){} },
  addEventListener(){}, clearTimeout(){}, clearInterval(){}, setTimeout(){}, setInterval(){},
  fetch: async (url, options = {}) => {
    requests.push({ url, options, local: localStorage.getItem(key), session: sessionStorage.getItem(key) })
    if (variant === 'offline') throw Error('offline')
    return respond(url, options)
  }
})
context.window = context
const run = src => vm.runInContext(src, context)
const wait = () => new Promise(resolve => setImmediate(resolve))
run(js)
await wait()
if (scenario === 'C01') {
  for (const r of requests) {
    assert.equal(r.local, null, 'legacy local value present at first request')
    assert.equal(r.session, null, 'legacy session value present at first request')
    assert.ok(!JSON.stringify(r.options).includes(secret))
  }
  assert.equal(localStorage.getItem(key), null)
  assert.equal(sessionStorage.getItem(key), null)
  assert.equal(localStorage.getItem('mail198_theme'), 'dark')
  process.exit(0)
}
requests.length = 0
const select = address => {
  localStorage.setItem('mail198_prefix', 'sam')
  localStorage.setItem('mail198_mailbox_address', address)
}
const ok = data => Response.json({success:true, data})
const message = name => ({ id:'7', subject:name, text:name, from:'sender@example.org',
  body:{ text:name, html:'<script>parent.fetch("/send")<\/script>' },
  html:['<script>parent.fetch("/send")<\/script>'] })
if (scenario === 'M20') {
  if (variant === 'prefix') {
    localStorage.setItem('mail198_prefix', 'sam')
    await run('refresh(true)')
    assert.ok(!requests.some(r => /mailbox|messages/.test(r.url)), 'bare prefix used for inbox')
  } else {
    const detail = variant === 'detail'
    const load = detail ? 'openDetail("7")' : 'refresh(true)'
    const pending = []
    respond = (url, options) => !options.method || options.method === 'GET'
      ? new Promise(resolve => pending.push({url, resolve})) : ok({})
    select(B)
    const late = run(load)
    select(A)
    const current = run(load)
    assert.equal(pending.length, 2)
    function finish(i, name) {
      const {url, resolve} = pending[i]
      const row = message(name)
      if (url.includes('/api/v1/mailbox/')) resolve(Response.json(detail ? row : [row]))
      else resolve(ok(detail ? row : {messages:[row], total:1, unreadCount:1}))
    }
    finish(1,'A-current')
    await current
    finish(0,'B-late')
    await late
    const rendered = element(detail ? 'mailDetail' : 'mailList').innerHTML
    assert.ok(rendered.includes('A-current') && !rendered.includes('B-late'), 'stale or missing A content')
    for (const [i, a] of [B,A].entries()) assert.ok(decodeURIComponent(pending[i].url).includes(a), 'request omitted domain')
    if (!detail) assert.equal(Number(element('cntAll').textContent), 1)
    assert.ok(!Object.hasOwn(JSON.parse(localStorage.getItem('mail198_read') || '{}'), 'sam'))
  }
}
if (scenario === 'M21') {
  select(A)
  run('confirmUI = async () => true; MAILS = [{id:"7"},{id:"8"}]; SEL = new Set(["7","8"])')
  respond = async (url, opts) => {
    if (opts.method === 'DELETE') return new Response(null, {status:url.includes('/8') ? 502 : 204})
    if (url.includes('sources')) return ok({data:'raw-A'})
    if (url.includes('/7')) return ok(message('detail'))
    return ok({messages:[],total:0,unreadCount:0})
  }
  const actions = {detail:'openDetail("7")',source:'showSource("7")',single:'deleteMail("7")',batch:'batchDel()',clear:'clearAll()'}
  await run(actions[variant])
  await wait()
  assert.ok(requests.length > 0)
  for (const {url, options} of requests) {
    assert.match(url, /^\/v1\/(messages|sources|inboxes)/)
    assert.ok(decodeURIComponent(url).includes(A) || options.body?.includes(A), 'full address missing')
    assert.notEqual(options.credentials, 'omit')
  }
  if (variant === 'batch') {
    assert.equal(requests.filter(r => r.options.method === 'DELETE').length, 2)
    assert.match(element('toast').textContent, /失败.*8|8.*失败/)
  }
  if (variant === 'clear') assert.equal(localStorage.getItem('mail198_mailbox_address'), A)
}
if (scenario === 'C09') {
  select(A)
  respond = async url => url.includes('/api/v1/') ? Response.json(message('private-content')) : ok(message('private-content'))
  await run('openDetail("7")')
  const pane = element('mailDetail')
  assert.match(pane.innerHTML, /private-content/)
  assert.match(pane.innerHTML, /<iframe[^>]*sandbox=""/)
  assert.doesNotMatch(pane.innerHTML, /<script>/)
  await run('logout()')
  assert.doesNotMatch(pane.innerHTML, /private-content/, 'protected content left in DOM after logout')
  assert.ok(!requests.some(r => r.url === '/send'))
}

if (scenario === 'C03') {
  element('loginPwd').value = secret
  respond = async url => url === '/auth'
    ? Response.json({ok:true, csrfToken:'test-nonce'})
    : Response.json({ok:true, domains:[], data:{items:[]}})
  run('init = () => {}')
  await run('doLogin()')
  await run('api("/api/domains")')
  const [login, ...later] = requests
  assert.equal(login.url, '/auth')
  assert.equal(login.options.method, 'POST')
  assert.equal(JSON.parse(login.options.body).password, secret)
  assert.ok(!JSON.stringify(later).includes(secret), 'password retransmitted')
  assert.equal(element('loginPwd').value, '')
  for (const store of [localStorage, sessionStorage]) assert.equal(store.getItem(key), null)
}
if (scenario === 'C05') {
  element('mailDetail').innerHTML = 'protected-marker'
  element('historyDetail').innerHTML = 'protected-marker'
  run('autoTimer = 42')
  let stopped = false
  context.clearInterval = id => { if (id === 42) stopped = true }
  await run('api("/api/domains").catch(() => {})')
  assert.ok(stopped, 'polling continued after 401')
  for (const id of ['mailDetail','historyDetail']) assert.ok(!element(id).innerHTML.includes('protected-marker'))
}
if (scenario === 'Q02') {
  select(A)
  element('addrText').dataset = { addr:B, prefix:'sam' }
  respond = async () => Response.json({success:false,errorCode:'quota_exceeded'}, {status:429})
  await run('useAddr()')
  assert.ok(requests.length > 0)
  assert.equal(localStorage.getItem('mail198_mailbox_address'), A, 'quota failure changed current address')
}
