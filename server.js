import express from 'express';
import cookieParser from 'cookie-parser';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import pg from 'pg';
import { randomBytes } from 'node:crypto';
import { crearCuotas } from './cuotas.js';

const { DATABASE_URL, JWT_SECRET, PORT = 3000, NODE_ENV } = process.env;
if (!DATABASE_URL || !JWT_SECRET) throw new Error('Faltan DATABASE_URL o JWT_SECRET');
const db = new pg.Pool({ connectionString: DATABASE_URL });
db.on('error', e => console.error(e.message));
await db.query(`
  CREATE TABLE IF NOT EXISTS usuarios(id SERIAL PRIMARY KEY, usuario TEXT UNIQUE NOT NULL, clave TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS metas(id SERIAL PRIMARY KEY, usuario_id INT NOT NULL REFERENCES usuarios ON DELETE CASCADE, nombre TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS cuotas(id SERIAL PRIMARY KEY, meta_id INT NOT NULL REFERENCES metas ON DELETE CASCADE, valor INT NOT NULL, pagada BOOLEAN NOT NULL DEFAULT false);
  ALTER TABLE metas ADD COLUMN IF NOT EXISTS fecha DATE;
  ALTER TABLE metas ADD COLUMN IF NOT EXISTS icono TEXT;
  ALTER TABLE cuotas ADD COLUMN IF NOT EXISTS pagada_en TIMESTAMPTZ;
  ALTER TABLE cuotas ADD COLUMN IF NOT EXISTS pagada_por INT REFERENCES usuarios ON DELETE SET NULL;
  ALTER TABLE cuotas ADD COLUMN IF NOT EXISTS libre BOOLEAN NOT NULL DEFAULT false;
  ALTER TABLE metas ADD COLUMN IF NOT EXISTS codigo TEXT UNIQUE;
  ALTER TABLE cuotas ADD COLUMN IF NOT EXISTS ajuste BOOLEAN NOT NULL DEFAULT false;
  CREATE TABLE IF NOT EXISTS participantes(meta_id INT REFERENCES metas ON DELETE CASCADE, usuario_id INT REFERENCES usuarios ON DELETE CASCADE, PRIMARY KEY(meta_id,usuario_id));
  UPDATE cuotas c SET pagada_por=m.usuario_id FROM metas m WHERE c.meta_id=m.id AND c.pagada AND c.pagada_por IS NULL;
`);

const app = express();
app.set('trust proxy', 1);
const fallos = new Map(); // 5 intentos fallidos bloquean 15 minutos
const bloqueado = k => { const f = fallos.get(k); if (f && Date.now() > f.hasta) fallos.delete(k); return fallos.get(k)?.n >= 5; };
const fallo = k => fallos.set(k, { n: (fallos.get(k)?.n || 0) + 1, hasta: Date.now() + 15 * 6e4 });
const muchos = res => res.status(429).json({ error: 'Demasiados intentos. Espera 15 minutos.' });
const ICONOS = ['🐷','🏍️','💻','📱','🚗','✈️','🏠','🛋️','🎮','🎓'];
const limpiar = b => ({
  nombre: String(b?.nombre ?? '').trim().slice(0, 60),
  icono: ICONOS.includes(b?.icono) ? b.icono : '🐷',
  fecha: /^\d{4}-\d{2}-\d{2}$/.test(b?.fecha) && !Number.isNaN(Date.parse(b.fecha)) && new Date(b.fecha).toISOString().startsWith(b.fecha) ? b.fecha : null
});
app.use(express.json(), cookieParser(), express.static('public'));
const opciones = { httpOnly: true, sameSite: 'lax', secure: NODE_ENV === 'production' };
const entrar = (res, u) => res.cookie('token', jwt.sign({ id: u.id }, JWT_SECRET, { expiresIn: '7d' }), { ...opciones, maxAge: 7 * 864e5 }).json({ usuario: u.usuario });
const datos = req => ({ u: String(req.body?.usuario ?? '').trim().toLowerCase(), c: String(req.body?.clave ?? '') });

app.post('/api/registro', async (req, res) => {
  const { u, c } = datos(req);
  if (u.length < 3 || c.length < 6) return res.status(400).json({ error: 'Usuario de 3+ letras y clave de 6+.' });
  const r = await db.query('INSERT INTO usuarios(usuario,clave) VALUES($1,$2) ON CONFLICT DO NOTHING RETURNING id,usuario', [u, await bcrypt.hash(c, 10)]);
  if (!r.rows[0]) return res.status(409).json({ error: 'Ese usuario ya existe.' });
  entrar(res, r.rows[0]);
});
app.post('/api/login', async (req, res) => {
  const { u, c } = datos(req);
  const llave = req.ip + u;
  if (bloqueado(llave)) return muchos(res);
  const fila = (await db.query('SELECT * FROM usuarios WHERE usuario=$1', [u])).rows[0];
  if (!fila || !(await bcrypt.compare(c, fila.clave))) return (fallo(llave), res.status(401).json({ error: 'Usuario o clave incorrectos.' }));
  fallos.delete(llave);
  entrar(res, fila);
});
app.post('/api/salir', (req, res) => res.clearCookie('token', opciones).json({}));

app.use('/api', (req, res, next) => {
  try { req.uid = jwt.verify(req.cookies.token, JWT_SECRET).id; next(); }
  catch { res.status(401).json({ error: 'Inicia sesión.' }); }
});

app.post('/api/clave', async (req, res) => {
  const llave = 'clave' + req.uid, nueva = String(req.body?.nueva ?? '');
  if (bloqueado(llave)) return muchos(res);
  if (nueva.length < 6) return res.status(400).json({ error: 'La clave nueva necesita 6+ caracteres.' });
  const fila = (await db.query('SELECT clave FROM usuarios WHERE id=$1', [req.uid])).rows[0];
  if (!fila || !(await bcrypt.compare(String(req.body?.actual ?? ''), fila.clave))) { fallo(llave); return res.status(400).json({ error: 'La clave actual no coincide.' }); }
  await db.query('UPDATE usuarios SET clave=$1 WHERE id=$2', [await bcrypt.hash(nueva, 10), req.uid]);
  res.json({});
});
app.patch('/api/metas/:id', async (req, res) => {
  const m = limpiar(req.body);
  if (!m.nombre) return res.status(400).json({ error: 'Ponle nombre a la meta.' });
  const r = await db.query('UPDATE metas SET nombre=$1, fecha=$2, icono=$3 WHERE id=$4 AND usuario_id=$5',
    [m.nombre, m.fecha, m.icono, Number(req.params.id) || 0, req.uid]);
  res.status(r.rowCount ? 200 : 404).json({});
});
// $u es siempre el usuario de la sesión
const acceso = u => `(m.usuario_id=${u} OR EXISTS(SELECT 1 FROM participantes p WHERE p.meta_id=m.id AND p.usuario_id=${u}))`;
const puedeQuitar = u => `(c.pagada_por=${u} OR (m.usuario_id=${u} AND NOT EXISTS(SELECT 1 FROM participantes q WHERE q.meta_id=m.id AND q.usuario_id=c.pagada_por)))`;
const num = v => Number.isInteger(Number(v)) && Number(v) > 0 && Number(v) < 2e9 ? Number(v) : 0;
app.get('/api/metas', async (req, res) => {
  const r = await db.query(`SELECT m.id, m.nombre, to_char(m.fecha,'YYYY-MM-DD') AS fecha, m.icono, m.usuario_id=$1 AS duena,
    CASE WHEN m.usuario_id=$1 THEN m.codigo END AS codigo,
    (SELECT json_agg(json_build_object('id',u.id,'usuario',u.usuario)) FROM usuarios u WHERE u.id=m.usuario_id OR u.id IN (SELECT usuario_id FROM participantes WHERE meta_id=m.id)) AS miembros,
    json_agg(json_build_object('id',c.id,'valor',c.valor,'pagada',c.pagada,'en',c.pagada_en,'por',c.pagada_por,'libre',c.libre,'ajuste',c.ajuste) ORDER BY c.id) AS cuotas
    FROM metas m JOIN cuotas c ON c.meta_id=m.id WHERE ${acceso('$1')} GROUP BY m.id ORDER BY m.id DESC`, [req.uid]);
  res.json({ yo: req.uid, metas: r.rows });
});
app.post('/api/metas/:id/codigo', async (req, res) => {
  const r = await db.query('UPDATE metas SET codigo=COALESCE(codigo,$1) WHERE id=$2 AND usuario_id=$3 RETURNING codigo',
    [randomBytes(5).toString('hex').toUpperCase(), num(req.params.id), req.uid]);
  res.status(r.rowCount ? 200 : 404).json(r.rows[0] || {});
});
app.post('/api/unirse', async (req, res) => {
  const llave = 'unir' + req.uid;
  if (bloqueado(llave)) return muchos(res);
  const m = (await db.query('SELECT id, usuario_id FROM metas WHERE codigo=$1', [String(req.body?.codigo ?? '').trim().toUpperCase()])).rows[0];
  if (!m) { fallo(llave); return res.status(404).json({ error: 'Ese código no existe.' }); }
  if (m.usuario_id !== req.uid) await db.query('INSERT INTO participantes VALUES($1,$2) ON CONFLICT DO NOTHING', [m.id, req.uid]);
  res.json({});
});
app.delete('/api/metas/:id/participantes/:uid', async (req, res) => {
  const r = await db.query('DELETE FROM participantes p USING metas m WHERE p.meta_id=m.id AND m.id=$1 AND p.usuario_id=$2 AND (m.usuario_id=$3 OR p.usuario_id=$3)',
    [num(req.params.id), num(req.params.uid), req.uid]);
  if (r.rowCount) await db.query('UPDATE metas SET codigo=NULL WHERE id=$1', [num(req.params.id)]);
  res.json({});
});
app.post('/api/metas/:id/abonos', async (req, res) => {
  const valor = num(req.body?.valor);
  if (!valor || valor > 1e8) return res.status(400).json({ error: 'Escribe un valor entre 1 y 100.000.000.' });
  const meta = num(req.params.id), c = await db.connect();
  try {
    await c.query('BEGIN');
    // Bloquea la meta para que dos abonos a la vez no descuenten lo mismo
    const m = await c.query(`SELECT 1 FROM metas m WHERE m.id=$1 AND ${acceso('$2')} FOR UPDATE`, [meta, req.uid]);
    if (!m.rowCount) return res.status(404).json({});
    const filas = (await c.query('SELECT id, valor, pagada FROM cuotas WHERE meta_id=$1 AND NOT libre ORDER BY id FOR UPDATE', [meta])).rows;
    // El reto de 52 semanas conserva su secuencia
    const reto = filas.length === 52 && filas.every((f, i) => f.valor === filas[0].valor * (i + 1));
    if (!reto) {
      const pendientes = filas.filter(f => !f.pagada).reverse();
      const falta = pendientes.reduce((a, f) => a + f.valor, 0);
      if (valor > falta) return res.status(400).json({ error: `Solo faltan $${falta.toLocaleString('es-CO')} en monedas pendientes.` });
      let resto = valor;
      for (const f of pendientes) {
        if (!resto) break;
        if (f.valor <= resto) await c.query('DELETE FROM cuotas WHERE id=$1', [f.id]);
        else await c.query('UPDATE cuotas SET valor=valor-$1 WHERE id=$2', [resto, f.id]);
        resto -= Math.min(resto, f.valor);
      }
    }
    await c.query('INSERT INTO cuotas(meta_id,valor,pagada,libre,pagada_en,pagada_por,ajuste) VALUES($1,$2,true,true,now(),$3,$4)', [meta, valor, req.uid, !reto]);
    await c.query('COMMIT');
    res.status(201).json({});
  } finally {
    await c.query('ROLLBACK').catch(() => {});
    c.release();
  }
});
app.delete('/api/abonos/:id', async (req, res) => {
  // Un abono que descontó monedas vuelve como moneda pendiente
  await db.query(`UPDATE cuotas c SET libre=false, ajuste=false, pagada=false, pagada_en=NULL, pagada_por=NULL FROM metas m
    WHERE c.meta_id=m.id AND c.id=$1 AND c.libre AND c.ajuste AND ${acceso('$2')} AND ${puedeQuitar('$2')}`, [num(req.params.id), req.uid]);
  await db.query(`DELETE FROM cuotas c USING metas m WHERE c.meta_id=m.id AND c.id=$1 AND c.libre AND ${acceso('$2')} AND ${puedeQuitar('$2')}`, [num(req.params.id), req.uid]);
  res.json({});
});
app.post('/api/metas', async (req, res) => {
  const { nombre, icono, fecha } = limpiar(req.body);
  if (!nombre) return res.status(400).json({ error: 'Ponle nombre a la meta.' });
  const valores = crearCuotas(req.body);
  await db.query(`WITH m AS (INSERT INTO metas(usuario_id,nombre,fecha,icono) VALUES($1,$2,$4,$5) RETURNING id)
    INSERT INTO cuotas(meta_id,valor) SELECT m.id, v FROM m, unnest($3::int[]) AS v`, [req.uid, nombre, valores, fecha, icono]);
  res.status(201).json({});
});
app.patch('/api/cuotas/:id', async (req, res) => {
  const marcar = req.body?.pagada === true;
  const r = await db.query(`UPDATE cuotas c SET pagada=${marcar}, pagada_en=${marcar ? 'now()' : 'NULL'}, pagada_por=${marcar ? '$2::int' : 'NULL'}
    FROM metas m WHERE c.id=$1 AND c.meta_id=m.id AND NOT c.libre AND ${acceso('$2')} AND ${marcar ? 'NOT c.pagada' : puedeQuitar('$2')}`, [num(req.params.id), req.uid]);
  if (!r.rowCount) return res.status(409).json({ error: 'Esa cuota la marcó otra persona.' });
  res.json({});
});
app.delete('/api/metas/:id', async (req, res) => {
  await db.query('DELETE FROM metas WHERE id=$1 AND usuario_id=$2', [Number(req.params.id) || 0, req.uid]);
  res.json({});
});
app.use((e, req, res, next) => {
  if (!e.status) console.error(e);
  res.status(e.status || 500).json({ error: e.status ? e.message : 'Algo falló, intenta de nuevo.' });
});
app.listen(PORT, () => console.log(`Abre http://localhost:${PORT}`));
