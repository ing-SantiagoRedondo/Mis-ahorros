import express from 'express';
import cookieParser from 'cookie-parser';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import pg from 'pg';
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
app.get('/api/metas', async (req, res) => {
  const r = await db.query(`SELECT m.id, m.nombre, to_char(m.fecha,'YYYY-MM-DD') AS fecha, m.icono, json_agg(json_build_object('id',c.id,'valor',c.valor,'pagada',c.pagada,'en',c.pagada_en) ORDER BY c.id) AS cuotas
    FROM metas m JOIN cuotas c ON c.meta_id=m.id WHERE m.usuario_id=$1 GROUP BY m.id ORDER BY m.id DESC`, [req.uid]);
  res.json(r.rows);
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
  const r = await db.query(`UPDATE cuotas c SET pagada=$1, pagada_en=CASE WHEN $1 THEN COALESCE(c.pagada_en, now()) END FROM metas m WHERE c.id=$2 AND c.meta_id=m.id AND m.usuario_id=$3`,
    [req.body?.pagada === true, Number(req.params.id) || 0, req.uid]);
  res.status(r.rowCount ? 200 : 404).json({});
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
