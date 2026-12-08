import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { mapFactSheet, itComponentKind, normalizeBaseUrl, runSync } from '../../supabase/functions/leanix-sync/leanix.js'

const CTX = { baseUrl: 'https://eu-10.leanix.net', workspace: 'acme' }

test('mapFactSheet: Application', () => {
  const item = mapFactSheet({
    id: 'a1', type: 'Application', name: 'Webshop', displayName: 'Webshop 2.0', description: 'Shop',
    businessCriticality: 'missionCritical', lifecycle: { asString: 'active' },
    tags: [{ name: 'EU', tagGroup: { name: 'Region' } }, { name: 'Cloud', tagGroup: null }],
    subscriptions: { edges: [
      { node: { type: 'OBSERVER', user: { displayName: 'Max' } } },
      { node: { type: 'RESPONSIBLE', user: { displayName: 'Eva Muster', email: 'eva@x.de' } } },
      { node: { type: 'RESPONSIBLE', user: { displayName: null, email: 'tom@x.de' } } },
    ] },
    relApplicationToUserGroup: { edges: [{ node: { factSheet: { name: 'Vertrieb' } } }] },
  }, CTX)
  assert.equal(item.name, 'Webshop 2.0')
  assert.equal(item.kind, 'application')
  assert.equal(item.criticality, 'critical')
  assert.equal(item.owner, 'Eva Muster, tom@x.de')
  assert.equal(item.business_unit, 'Vertrieb')
  assert.equal(item.lifecycle, 'active')
  assert.deepEqual(item.tags, ['Region: EU', 'Cloud'])
  assert.equal(item.external_url, 'https://eu-10.leanix.net/acme/factsheet/Application/a1')
  assert.ok(item.mastered_fields.includes('criticality'))
  assert.equal(item.external_data.leanix_name, 'Webshop')
})

test('mapFactSheet: IT Component – Kritikalität bleibt im Tool', () => {
  const item = mapFactSheet({ id: 'c1', type: 'ITComponent', name: 'PostgreSQL 16', category: 'software',
    subscriptions: { edges: [{ node: { type: 'ACCOUNTABLE', user: { displayName: 'Ops' } } }] } }, { ...CTX, workspace: null })
  assert.equal(item.kind, 'database')
  assert.equal(item.criticality, null)
  assert.equal(item.owner, 'Ops')
  assert.equal(item.business_unit, null)
  assert.equal(item.external_url, null)
  assert.ok(!item.mastered_fields.includes('criticality'))
  assert.ok(!item.mastered_fields.includes('business_unit'))
})

test('itComponentKind', () => {
  assert.equal(itComponentKind('Thales Luna HSM', 'hardware'), 'hsm')
  assert.equal(itComponentKind('Azure Key Vault', 'paas'), 'kms')
  assert.equal(itComponentKind('Oracle Database 19c', 'software'), 'database')
  assert.equal(itComponentKind('Dell PowerEdge R750', 'hardware'), 'host')
  assert.equal(itComponentKind('Cisco Catalyst', 'network'), 'network_device')
  assert.equal(itComponentKind('Salesforce', 'saas'), 'cloud_service')
  assert.equal(itComponentKind('OpenShift', 'software'), 'container')
  assert.equal(itComponentKind('Apache Tomcat', 'software'), 'other')
})

test('normalizeBaseUrl lässt nur *.leanix.net zu', () => {
  assert.equal(normalizeBaseUrl(' https://EU-10.leanix.net/ '), 'https://eu-10.leanix.net')
  assert.throws(() => normalizeBaseUrl('https://leanix.net.evil.com'))
  assert.throws(() => normalizeBaseUrl('http://eu-10.leanix.net'))
})

// --- runSync gegen einen LeanIX-Mock -------------------------------------
let server
let base
const calls = []
let failPage = false

function fakeJwt(claims) {
  const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url')
  return `${enc({ alg: 'none' })}.${enc(claims)}.sig`
}

before(async () => {
  server = http.createServer(async (req, res) => {
    let raw = ''
    for await (const c of req) raw += c
    calls.push({ url: req.url, auth: req.headers.authorization, body: raw })
    res.setHeader('Content-Type', 'application/json')
    if (req.url === '/services/mtm/v1/oauth2/token') {
      if (req.headers.authorization !== `Basic ${Buffer.from('apitoken:good').toString('base64')}`) {
        res.statusCode = 401
        return res.end('{}')
      }
      return res.end(JSON.stringify({ access_token: fakeJwt({ principal: { permission: { workspaceName: 'acme' } } }) }))
    }
    if (req.url === '/services/pathfinder/v1/graphql') {
      const { variables } = JSON.parse(raw)
      if (variables.type === 'Application') {
        if (!variables.after) {
          return res.end(JSON.stringify({ data: { allFactSheets: { totalCount: 3, pageInfo: { hasNextPage: true, endCursor: 'p2' },
            edges: [{ node: { id: 'a1', type: 'Application', name: 'Webshop', status: 'ACTIVE', businessCriticality: 'businessCritical' } },
                    { node: { id: 'a2', type: 'Application', name: 'Alt', status: 'ARCHIVED' } }] } } }))
        }
        if (failPage) {
          return res.end(JSON.stringify({ errors: [{ message: 'boom' }] }))
        }
        return res.end(JSON.stringify({ data: { allFactSheets: { totalCount: 3, pageInfo: { hasNextPage: false, endCursor: null },
          edges: [{ node: { id: 'a3', type: 'Application', name: 'CRM', status: 'ACTIVE' } }] } } }))
      }
      return res.end(JSON.stringify({ data: { allFactSheets: { totalCount: 1, pageInfo: { hasNextPage: false },
        edges: [{ node: { id: 'c1', type: 'ITComponent', name: 'AWS KMS', category: 'service', status: 'ACTIVE' } }] } } }))
    }
    res.statusCode = 404
    res.end('{}')
  })
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  base = `http://127.0.0.1:${server.address().port}`
})
after(() => server.close())

// Der Client erlaubt nur https://*.leanix.net – für den Test auf den Mock umleiten
const viaMock = (url, init) => fetch(String(url).replace('https://eu-10.leanix.net', base), init)

test('runSync lädt alle Seiten und Typen, lässt Archivierte aus', async () => {
  failPage = false
  const { items, workspace, counts } = await runSync({ baseUrl: 'https://eu-10.leanix.net', apiToken: 'good', types: ['Application', 'ITComponent'], fetchImpl: viaMock })
  assert.equal(workspace, 'acme')
  assert.deepEqual(items.map((i) => i.external_id).sort(), ['a1', 'a3', 'c1'])
  assert.deepEqual(counts, { Application: 2, ITComponent: 1 })
  assert.equal(items.find((i) => i.external_id === 'c1').kind, 'kms')
  assert.equal(items.find((i) => i.external_id === 'a1').criticality, 'high')
  const gql = calls.filter((c) => c.url.endsWith('/graphql'))
  assert.ok(gql.every((c) => c.auth?.startsWith('Bearer ')))
})

test('runSync bricht bei fehlerhafter Seite ab (kein Teilergebnis)', async () => {
  failPage = true
  await assert.rejects(runSync({ baseUrl: 'https://eu-10.leanix.net', apiToken: 'good', types: ['Application'], fetchImpl: viaMock }), /boom/)
})

test('runSync meldet abgelehnten Token verständlich', async () => {
  await assert.rejects(runSync({ baseUrl: 'https://eu-10.leanix.net', apiToken: 'bad', types: ['Application'], fetchImpl: viaMock }), /API-Token abgelehnt/)
})
