const express = require('express'), { Pool } = require('pg'), bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken');
const app = express();
app.use(express.json());
app.use(express.static('public'));
const db = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL ? { rejectUnauthorized: false } : false });
const SECRET = process.env.JWT_SECRET || 'change-this-secret';
const q = (s, p) => db.query(s, p).then(r => r.rows);
const h = f => (req, res) => f(req, res).catch(e => { console.error(e); res.status(500).json({ error: 'Server error' }); });
const TYPES = ['eggs', 'mortality', 'birth', 'bought', 'sold', 'feed', 'health', 'expense', 'income', 'planting', 'activity', 'harvest'];
const KINDS = ['goat', 'sheep', 'chicken', 'turkey', 'crop'];

async function init() {
  await q(`create table if not exists users(id serial primary key, name text not null, username text unique not null, password_hash text not null, role text not null default 'worker')`);
  await q(`create table if not exists batches(id serial primary key, kind text not null, name text not null, count int not null default 0, notes text)`);
  await q(`create table if not exists entries(id serial primary key, batch_id int references batches(id) on delete set null, type text not null, qty numeric not null default 0, amount numeric not null default 0, note text, date date not null default current_date, user_id int references users(id) on delete set null, created_at timestamptz default now())`);
}
const sign = u => jwt.sign({ id: u.id, role: u.role, name: u.name }, SECRET, { expiresIn: '30d' });
const auth = (req, res, next) => {
  try { req.user = jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), SECRET); next(); }
  catch { res.status(401).json({ error: 'Please log in' }); }
};
const owner = (req, res, next) => req.user.role === 'owner' ? next() : res.status(403).json({ error: 'Owner only' });

app.get('/api/setup', h(async (req, res) => res.json({ needsSetup: (await q('select 1 from users limit 1')).length === 0 })));

app.post('/api/register-owner', h(async (req, res) => {
  if ((await q('select 1 from users limit 1')).length) return res.status(403).json({ error: 'Already set up' });
  const { name, username, password } = req.body;
  if (!name || !username || !password || password.length < 6) return res.status(400).json({ error: 'Fill all fields (password 6+ characters)' });
  const [u] = await q(`insert into users(name,username,password_hash,role) values($1,$2,$3,'owner') returning *`, [name, username.toLowerCase(), await bcrypt.hash(password, 10)]);
  res.json({ token: sign(u), user: { name: u.name, role: u.role } });
}));

app.post('/api/login', h(async (req, res) => {
  const [u] = await q('select * from users where username=$1', [(req.body.username || '').toLowerCase()]);
  if (!u || !(await bcrypt.compare(req.body.password || '', u.password_hash))) return res.status(401).json({ error: 'Wrong username or password' });
  res.json({ token: sign(u), user: { name: u.name, role: u.role } });
}));

app.get('/api/users', auth, owner, h(async (req, res) => res.json(await q('select id,name,username,role from users order by id'))));
app.post('/api/users', auth, owner, h(async (req, res) => {
  const { name, username, password } = req.body;
  if (!name || !username || !password || password.length < 6) return res.status(400).json({ error: 'Fill all fields (password 6+ characters)' });
  try { await q(`insert into users(name,username,password_hash) values($1,$2,$3)`, [name, username.toLowerCase(), await bcrypt.hash(password, 10)]); res.json({ ok: 1 }); }
  catch { res.status(400).json({ error: 'Username already taken' }); }
}));
app.delete('/api/users/:id', auth, owner, h(async (req, res) => {
  if (+req.params.id === req.user.id) return res.status(400).json({ error: 'You cannot delete yourself' });
  await q('delete from users where id=$1', [req.params.id]); res.json({ ok: 1 });
}));

app.get('/api/batches', auth, h(async (req, res) => res.json(await q(`
  select b.id,b.kind,b.name,b.notes, b.count + coalesce(sum(case e.type when 'mortality' then -e.qty when 'sold' then -e.qty when 'birth' then e.qty when 'bought' then e.qty else 0 end),0)::int as current
  from batches b left join entries e on e.batch_id=b.id group by b.id order by b.kind,b.name`))));
app.post('/api/batches', auth, owner, h(async (req, res) => {
  const { kind, name, count, notes } = req.body;
  if (!KINDS.includes(kind) || !name) return res.status(400).json({ error: 'Choose a type and give a name' });
  await q('insert into batches(kind,name,count,notes) values($1,$2,$3,$4)', [kind, name, +count || 0, notes || '']); res.json({ ok: 1 });
}));
app.delete('/api/batches/:id', auth, owner, h(async (req, res) => { await q('delete from batches where id=$1', [req.params.id]); res.json({ ok: 1 }); }));

app.get('/api/entries', auth, h(async (req, res) => res.json(await q(`
  select e.id,e.type,e.qty,e.amount,e.note,to_char(e.date,'YYYY-MM-DD') as date,b.name as batch,b.kind,u.name as who
  from entries e left join batches b on b.id=e.batch_id left join users u on u.id=e.user_id
  order by e.date desc,e.id desc limit 100`))));
app.post('/api/entries', auth, h(async (req, res) => {
  const { batch_id, type, qty, amount, note, date } = req.body;
  if (!TYPES.includes(type)) return res.status(400).json({ error: 'Choose what you are recording' });
  await q('insert into entries(batch_id,type,qty,amount,note,date,user_id) values($1,$2,$3,$4,$5,$6,$7)',
    [batch_id || null, type, Math.abs(+qty) || 0, Math.abs(+amount) || 0, note || '', date || new Date().toISOString().slice(0, 10), req.user.id]);
  res.json({ ok: 1 });
}));
app.delete('/api/entries/:id', auth, owner, h(async (req, res) => { await q('delete from entries where id=$1', [req.params.id]); res.json({ ok: 1 }); }));

app.get('/api/summary', auth, h(async (req, res) => {
  const [m] = await q(`select
    coalesce(sum(case when type in ('sold','income') then amount end),0) as income,
    coalesce(sum(case when type in ('bought','feed','health','expense','planting') then amount end),0) as expense
    from entries where date >= date_trunc('month',current_date)`);
  const [w] = await q(`select coalesce(sum(case when type='eggs' then qty end),0) as eggs, coalesce(sum(case when type='mortality' then qty end),0) as deaths from entries where date >= current_date - 6`);
  res.json({ income: +m.income, expense: +m.expense, eggs: +w.eggs, deaths: +w.deaths });
}));

const port = process.env.PORT || 3000;
init().then(() => app.listen(port, () => console.log('Farm app running on ' + port))).catch(e => { console.error(e); process.exit(1); });
