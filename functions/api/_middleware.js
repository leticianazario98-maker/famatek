
const enc = new TextEncoder();

const json = (x, status = 200, headers = {}) =>
  new Response(JSON.stringify(x), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      ...headers
    }
  });

const hex = b => Array.from(new Uint8Array(b),
  x => x.toString(16).padStart(2, '0')).join('');

async function sign(secret, s) {
  const k = await crypto.subtle.importKey(
    'raw', enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false, ['sign']
  );
  return hex(await crypto.subtle.sign(
    'HMAC', k, enc.encode(s)
  ));
}

function equal(a, b) {
  if (typeof a !== 'string' ||
      typeof b !== 'string' ||
      a.length !== b.length) return false;
  let n = 0;
  for (let i = 0; i < a.length; i++)
    n |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return n === 0;
}

const cookie = (value, age) =>
  `famatek_session=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${age}`;

function valid(r) {
  return r &&
    typeof r.id === 'string' &&
    /^[a-f0-9-]{36}$/i.test(r.id) &&
    typeof r.sale_date === 'string' &&
    /^\d{4}-\d{2}-\d{2}$/.test(r.sale_date) &&
    !isNaN(Date.parse(r.sale_date)) &&
    new Date(r.sale_date + 'T00:00:00Z')
      .toISOString().slice(0, 10) === r.sale_date &&
    typeof r.product === 'string' &&
    r.product.trim().length > 0 &&
    r.product.length <= 500 &&
    Number.isInteger(r.qty) &&
    r.qty > 0 &&
    r.qty <= 2147483647 &&
    Number.isFinite(r.unit_price) &&
    r.unit_price >= 0 &&
    r.unit_price < 1e12 &&
    typeof r.payment === 'string' &&
    r.payment.length <= 100 &&
    (r.batch_id == null ||
      (typeof r.batch_id === 'string' &&
       r.batch_id.length <= 36));
}

export async function onRequest({ request, env }) {
  try {
    const url = new URL(request.url);
    const path = url.pathname.slice(5);
    const method = request.method;
    const secret = env.STORE_PASSWORD;

    if (!secret || secret.length < 16 || !env.DB)
      return json({
        error: 'Configure DB e STORE_PASSWORD (mínimo 16 caracteres) no Cloudflare.'
      }, 503);

    if (method !== 'GET' &&
        request.headers.get('Origin') !== url.origin)
      return json({ error: 'Origem não permitida.' }, 403);

    if (path === 'login' && method === 'POST') {
      const { password } = await request.json();

      if (typeof password !== 'string' ||
          password.length > 1024 ||
          !equal(await sign(secret, password),
                 await sign(secret, secret)))
        return json({ error: 'Senha incorreta.' }, 401);

      const value =
        String(Math.floor(Date.now() / 1000) + 43200) +
        '.' + crypto.randomUUID();

      return json({ ok: true }, 200, {
        'Set-Cookie': cookie(
          value + '.' + await sign(secret, value),
          43200
        )
      });
    }

    const token = request.headers.get('Cookie')
      ?.match(/(?:^|;\s*)famatek_session=([^;]+)/)?.[1] || '';

    const [expiry, nonce, sig] = token.split('.');

    if (!nonce || !sig ||
        Number(expiry) <= Date.now() / 1000 ||
        !Number.isFinite(Number(expiry)) ||
        !equal(sig, await sign(secret, expiry + '.' + nonce)))
      return json({
        error: 'Entre com a senha da loja.'
      }, 401);

    if (path === 'session' && method === 'GET')
      return json({ ok: true });

    if (path === 'logout' && method === 'POST')
      return json({ ok: true }, 200, {
        'Set-Cookie': cookie('', 0)
      });

    if (path !== 'sales')
      return json({ error: 'Não encontrado.' }, 404);

    if (method === 'GET') {
      const { results } = await env.DB.prepare(
        'SELECT * FROM famatek_sales WHERE id > ? ORDER BY id LIMIT 500'
      ).bind(url.searchParams.get('after') || '').all();

      return json({ rows: results });
    }

    if (method === 'POST') {
      const rows = await request.json();

      if (!Array.isArray(rows) ||
          !rows.length ||
          rows.length > 50 ||
          !rows.every(valid))
        return json({ error: 'Registros inválidos.' }, 400);

      await env.DB.batch(rows.map(r =>
        env.DB.prepare(
          'INSERT INTO famatek_sales (id,sale_date,product,qty,unit_price,payment,batch_id) VALUES (?,?,?,?,?,?,?)'
        ).bind(
          r.id,
          r.sale_date,
          r.product,
          r.qty,
          Math.round(r.unit_price * 100) / 100,
          r.payment,
          r.batch_id || null
        )
      ));

      return json({ ok: true });
    }

    if (method === 'PUT') {
      const r = await request.json();

      if (!valid(r))
        return json({ error: 'Registro inválido.' }, 400);

      const result = await env.DB.prepare(
        'UPDATE famatek_sales SET sale_date=?,product=?,qty=?,unit_price=?,payment=? WHERE id=?'
      ).bind(
        r.sale_date,
        r.product,
        r.qty,
        Math.round(r.unit_price * 100) / 100,
        r.payment,
        r.id
      ).run();

      return result.meta.changes
        ? json({ ok: true })
        : json({ error: 'Venda não encontrada.' }, 404);
    }

    if (method === 'DELETE') {
      const { key, value } = await request.json();

      if (!['id', 'batch_id'].includes(key) ||
          typeof value !== 'string' ||
          !value || value.length > 36)
        return json({ error: 'Registro inválido.' }, 400);

      await env.DB.prepare(
        'DELETE FROM famatek_sales WHERE ' + key + ' = ?'
      ).bind(value).run();

      return json({ ok: true });
    }

    return json({ error: 'Método inválido.' }, 405);

  } catch (e) {
    console.error(e);
    return json({
      error: 'Não foi possível concluir a operação no banco.'
    }, 500);
  }
}
