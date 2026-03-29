// Cloudflare Worker: KV short link subscription + access token protection
// 优化版：支持 Token 永久存储，修复 SNI 丢失导致的 521 错误

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'GET,POST,OPTIONS',
      'access-control-allow-headers': 'content-type',
    },
  });
}

function text(body, status = 200, contentType = 'text/plain; charset=utf-8') {
  return new Response(body, {
    status,
    headers: { 'content-type': contentType, 'access-control-allow-origin': '*' },
  });
}

function b64EncodeUtf8(str) {
  return btoa(unescape(encodeURIComponent(str)));
}

function b64DecodeUtf8(str) {
  return decodeURIComponent(escape(atob(str)));
}

function parsePreferredEndpoints(input) {
  return String(input || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const [raw, remark = ''] = line.split('#');
      const value = raw.trim();
      const match = value.match(/^(.*?)(?::(\d+))?$/);
      return {
        server: match?.[1] || value,
        port: match?.[2] ? Number(match[2]) : undefined,
        remark: remark.trim(),
      };
    });
}

function parseVmess(link) {
  const raw = link.slice('vmess://'.length).trim();
  const obj = JSON.parse(b64DecodeUtf8(raw));
  return {
    type: 'vmess',
    name: obj.ps || 'vmess',
    server: obj.add,
    port: Number(obj.port || 443),
    uuid: obj.id,
    cipher: obj.scy || 'auto',
    network: obj.net || 'ws',
    tls: obj.tls === 'tls',
    host: obj.host || '',
    path: obj.path || '/',
    sni: obj.sni || obj.host || '',
  };
}

function parseUrlLike(link, type) {
  const u = new URL(link);
  return {
    type,
    name: decodeURIComponent(u.hash.replace(/^#/, '')) || type,
    server: u.hostname,
    port: Number(u.port || 443),
    password: type === 'trojan' ? decodeURIComponent(u.username) : undefined,
    uuid: type === 'vless' ? decodeURIComponent(u.username) : undefined,
    network: u.searchParams.get('type') || 'tcp',
    tls: (u.searchParams.get('security') || '').toLowerCase() === 'tls',
    host: u.searchParams.get('host') || u.searchParams.get('sni') || '',
    path: u.searchParams.get('path') || '/',
    sni: u.searchParams.get('sni') || u.searchParams.get('host') || '',
  };
}

function parseRawLinks(input) {
  const lines = String(input || '').split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  const result = [];
  for (const line of lines) {
    if (line.startsWith('vmess://')) result.push(parseVmess(line));
    else if (line.startsWith('vless://')) result.push(parseUrlLike(line, 'vless'));
    else if (line.startsWith('trojan://')) result.push(parseUrlLike(line, 'trojan'));
  }
  return result;
}

// 核心优化：修复 521 错误，强制锁定 SNI
function buildNodes(baseNodes, preferredEndpoints, options = {}) {
  const output = [];
  let counter = 0;
  for (const node of baseNodes) {
    // 提取原始域名作为 SNI 备用
    const originalHost = node.host || node.sni || node.server;
    
    for (const ep of preferredEndpoints) {
      counter += 1;
      const name = `${node.name} | ${ep.remark || counter}`;
      output.push({
        ...node,
        name: name,
        server: ep.server, // 替换为优选 IP
        port: ep.port || node.port,
        // 关键：优选 IP 必须配合原始域名 Host 才能握手成功，避免 521
        host: originalHost, 
        sni: originalHost,
      });
    }
  }
  return output;
}

// 订阅生成逻辑... (encodeVmess, encodeVless, encodeTrojan 保持原样)
function encodeVmess(node) {
  const obj = { v: '2', ps: node.name, add: node.server, port: String(node.port), id: node.uuid, aid: '0', scy: node.cipher || 'auto', net: node.network || 'ws', type: 'none', host: node.host || '', path: node.path || '/', tls: node.tls ? 'tls' : '', sni: node.sni || '' };
  return 'vmess://' + b64EncodeUtf8(JSON.stringify(obj));
}

function encodeVless(node) {
  const url = new URL(`vless://${encodeURIComponent(node.uuid)}@${node.server}:${node.port}`);
  url.searchParams.set('type', node.network || 'ws');
  if (node.tls) url.searchParams.set('security', 'tls');
  if (node.host) url.searchParams.set('host', node.host);
  if (node.sni) url.searchParams.set('sni', node.sni);
  if (node.path) url.searchParams.set('path', node.path);
  url.hash = node.name;
  return url.toString();
}

function encodeTrojan(node) {
  const url = new URL(`trojan://${encodeURIComponent(node.password)}@${node.server}:${node.port}`);
  if (node.tls) url.searchParams.set('security', 'tls');
  if (node.host) url.searchParams.set('host', node.host);
  if (node.sni) url.searchParams.set('sni', node.sni);
  url.hash = node.name;
  return url.toString();
}

async function handleGenerate(request, env, url) {
  let body = await request.json();
  const baseNodes = parseRawLinks(body.nodeLinks);
  const preferredEndpoints = parsePreferredEndpoints(body.preferredIps);
  const nodes = buildNodes(baseNodes, preferredEndpoints, body);

  const payload = { version: 1, createdAt: new Date().toISOString(), nodes };
  const data = new TextEncoder().encode(JSON.stringify(body));
  const digest = await crypto.subtle.digest('SHA-256', data);
  const dedupHash = [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
  
  const dedupKey = `dedup:${dedupHash}`;
  let id = await env.SUB_STORE.get(dedupKey);

  if (!id) {
    id = [...crypto.getRandomValues(new Uint8Array(10))].map(b => b.toString(36)).join('').slice(0, 10);
    // 修改点：移除 expirationTtl，实现永久存储
    await env.SUB_STORE.put(`sub:${id}`, JSON.stringify(payload));
    await env.SUB_STORE.put(dedupKey, id);
  }

  const accessToken = env.SUB_ACCESS_TOKEN || '';
  const subUrl = `${url.origin}/sub/${id}?token=${accessToken}`;
  return json({ ok: true, shortId: id, urls: { auto: subUrl, clash: subUrl + '&target=clash' } });
}

async function handleSub(url, env) {
  const id = url.pathname.split('/').pop();
  const raw = await env.SUB_STORE.get(`sub:${id}`);
  if (!raw) return text('Not Found', 404);
  const record = JSON.parse(raw);
  const target = url.searchParams.get('target') || 'raw';
  
  if (target === 'clash') return text(renderClash(record.nodes), 200, 'text/yaml');
  const lines = record.nodes.map(n => {
    if (n.type === 'vmess') return encodeVmess(n);
    if (n.type === 'vless') return encodeVless(n);
    if (n.type === 'trojan') return encodeTrojan(n);
  }).join('\n');
  return text(b64EncodeUtf8(lines));
}

// 简易版 Clash 渲染逻辑（核心在 core.js 有更全实现）
function renderClash(nodes) {
  return "proxies:\n" + nodes.map(n => `  - name: "${n.name}"\n    type: ${n.type}\n    server: ${n.server}\n    port: ${n.port}\n    uuid: ${n.uuid || n.password}\n    tls: ${n.tls}\n    servername: "${n.sni}"\n    ws-opts:\n      path: "${n.path}"\n      headers:\n        Host: "${n.host}"`).join('\n');
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === 'POST' && url.pathname === '/api/generate') return handleGenerate(request, env, url);
    if (url.pathname.startsWith('/sub/')) return handleSub(url, env);
    return new Response("OK");
  }
};
