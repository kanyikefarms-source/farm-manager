const express = require('express'), { Pool } = require('pg'), bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken');
const app = express();
app.use(express.json());
app.use(express.static('public'));
const db = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL ? { rejectUnauthorized: false } : false });
const SECRET = process.env.JWT_SECRET || 'change-this-secret';
const q = (s, p) => db.query(s, p).then(r => r.rows);
const h = f => (req, res) => f(req, res).catch(e => { console.error(e); res.status(500).json({ error: 'Server error' }); });
const TYPES = ['eggs', 'mortality', 'birth', 'bought', 'sold', 'feed', 'health', 'expense', 'income', 'planting', 'activity', 'harvest', 'milk', 'weight'];
const TODAY = "(now() at time zone 'Africa/Kampala')::date";
const KINDS = ['goat', 'sheep', 'chicken', 'turkey', 'crop'];

async function init() {
  await q(`create table if not exists users(id serial primary key, name text not null, username text unique not null, password_hash text not null, role text not null default 'worker')`);
  await q(`create table if not exists batches(id serial primary key, kind text not null, name text not null, count int not null default 0, notes text)`);
  await q(`create table if not exists entries(id serial primary key, batch_id int references batches(id) on delete set null, type text not null, qty numeric not null default 0, amount numeric not null default 0, note text, date date not null default current_date, user_id int references users(id) on delete set null, created_at timestamptz default now())`);
  await q('alter table entries add column if not exists category text');
  await q(`create table if not exists reminders(id serial primary key, batch_id int references batches(id) on delete cascade, title text not null, due date not null, repeat_days int not null default 0, done boolean not null default false, note text)`);
  await q(`create table if not exists stock(id serial primary key, item text not null, qty numeric not null, batch_id int references batches(id) on delete set null, date date not null default current_date, note text, user_id int references users(id) on delete set null)`);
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
  select b.id,b.kind,b.name,b.notes, b.count + coalesce(sum(case e.type when 'mortality' then -e.qty when 'sold' then -e.qty when 'birth' then e.qty when 'bought' then e.qty else 0 end),0)::int as current, coalesce(sum(case when e.type in ('sold','income') and e.date >= date_trunc('month', ${TODAY}) then e.amount end),0) as inc, coalesce(sum(case when e.type in ('bought','feed','health','expense','planting') and e.date >= date_trunc('month', ${TODAY}) then e.amount end),0) as exp, (select to_char(min(r.due),'YYYY-MM-DD') from reminders r where r.batch_id=b.id and not r.done) as next_due
  from batches b left join entries e on e.batch_id=b.id group by b.id order by b.kind,b.name`))));
app.post('/api/batches', auth, owner, h(async (req, res) => {
  let { kind, name, count, notes } = req.body;
  kind = String(kind || '').trim().toLowerCase().slice(0, 30);
  if (!kind || !name) return res.status(400).json({ error: 'Choose a type and give a name' });
  await q('insert into batches(kind,name,count,notes) values($1,$2,$3,$4)', [kind, name, +count || 0, notes || '']); res.json({ ok: 1 });
}));
app.delete('/api/batches/:id', auth, owner, h(async (req, res) => { await q('delete from batches where id=$1', [req.params.id]); res.json({ ok: 1 }); }));

app.get('/api/entries', auth, h(async (req, res) => res.json(await q(`
  select e.id,e.type,e.category,e.qty,e.amount,e.note,to_char(e.date,'YYYY-MM-DD') as date,b.name as batch,b.kind,u.name as who
  from entries e left join batches b on b.id=e.batch_id left join users u on u.id=e.user_id
  order by e.date desc,e.id desc limit 100`))));
app.post('/api/entries', auth, h(async (req, res) => {
  const { batch_id, type, category, qty, amount, note, date } = req.body;
  if (!TYPES.includes(type)) return res.status(400).json({ error: 'Choose what you are recording' });
  await q('insert into entries(batch_id,type,category,qty,amount,note,date,user_id) values($1,$2,$3,$4,$5,$6,$7,$8)',
    [batch_id || null, type, category || null, Math.abs(+qty) || 0, Math.abs(+amount) || 0, note || '', date || new Date().toISOString().slice(0, 10), req.user.id]);
  res.json({ ok: 1 });
}));
app.delete('/api/entries/:id', auth, owner, h(async (req, res) => { await q('delete from entries where id=$1', [req.params.id]); res.json({ ok: 1 }); }));

app.get('/api/summary', auth, h(async (req, res) => {
  const [m] = await q(`select
    coalesce(sum(case when type in ('sold','income') then amount end),0) as income,
    coalesce(sum(case when type in ('bought','feed','health','expense','planting') then amount end),0) as expense
    from entries where date >= date_trunc('month',current_date)`);
  const [w] = await q(`select coalesce(sum(case when type='eggs' then qty end),0) as eggs, coalesce(sum(case when type='mortality' then qty end),0) as deaths, coalesce(sum(case when type='milk' then qty end),0) as milk from entries where date >= current_date - 6`);
  const [t] = await q(`select count(*) as n, count(*) filter (where type in ('sold','income','bought','feed','health','expense','planting')) as m from entries where date = ${TODAY}`);
  const [rm] = await q(`select count(*) as n from reminders where not done and due <= ${TODAY} + 2`);
  res.json({ income: +m.income, expense: +m.expense, eggs: +w.eggs, deaths: +w.deaths, milk: +w.milk, today: +t.n, todayMoney: +t.m, due: +rm.n });
}));

app.get('/api/finance', auth, h(async (req, res) => res.json(await q(`
  select coalesce(nullif(category,''),type) as cat, case when type in ('sold','income') then 'in' else 'out' end as flow, sum(amount) as total
  from entries where amount>0 and type in ('sold','income','bought','feed','health','expense','planting') and date >= date_trunc('month',current_date)
  group by 1,2 order by total desc`))));

app.get('/api/reminders', auth, h(async (req, res) => res.json(await q(`select r.id,r.title,r.repeat_days,r.note,to_char(r.due,'YYYY-MM-DD') as due,(r.due - ${TODAY}) as days,b.name as batch,b.kind from reminders r left join batches b on b.id=r.batch_id where not r.done order by r.due`))));
app.post('/api/reminders', auth, owner, h(async (req, res) => {
  const { batch_id, title, due, repeat_days, note } = req.body;
  if (!title || !due) return res.status(400).json({ error: 'Enter what is due and the date' });
  await q('insert into reminders(batch_id,title,due,repeat_days,note) values($1,$2,$3,$4,$5)', [batch_id || null, title, due, +repeat_days || 0, note || '']); res.json({ ok: 1 });
}));
app.post('/api/reminders/:id/done', auth, h(async (req, res) => {
  const [r] = await q('update reminders set done=true where id=$1 returning *', [req.params.id]);
  if (r && r.repeat_days > 0) await q(`insert into reminders(batch_id,title,due,repeat_days,note) values($1,$2,$3::date + $4::int,$4,$5)`, [r.batch_id, r.title, r.due, r.repeat_days, r.note]);
  res.json({ ok: 1 });
}));
app.delete('/api/reminders/:id', auth, owner, h(async (req, res) => { await q('delete from reminders where id=$1', [req.params.id]); res.json({ ok: 1 }); }));

app.get('/api/stock', auth, h(async (req, res) => res.json({
  balances: await q('select item, sum(qty) as bal from stock group by item order by item'),
  moves: await q(`select s.id,s.item,s.qty,to_char(s.date,'YYYY-MM-DD') as date,s.note,b.name as batch,u.name as who from stock s left join batches b on b.id=s.batch_id left join users u on u.id=s.user_id order by s.date desc,s.id desc limit 50`) })));
app.post('/api/stock', auth, h(async (req, res) => {
  const { item, dir, qty, batch_id, date, note } = req.body;
  if (!item || !(+qty > 0)) return res.status(400).json({ error: 'Enter the feed name and a quantity' });
  await q('insert into stock(item,qty,batch_id,date,note,user_id) values($1,$2,$3,$4,$5,$6)', [item.trim(), dir === 'used' ? -Math.abs(+qty) : Math.abs(+qty), batch_id || null, date || new Date().toISOString().slice(0, 10), note || '', req.user.id]); res.json({ ok: 1 });
}));
app.delete('/api/stock/:id', auth, owner, h(async (req, res) => { await q('delete from stock where id=$1', [req.params.id]); res.json({ ok: 1 }); }));

app.get('/api/export', auth, owner, h(async (req, res) => {
  const rows = await q(`select to_char(e.date,'YYYY-MM-DD') as date,e.type,e.category,b.name as grp,b.kind,e.qty,e.amount,e.note,u.name as recorded_by from entries e left join batches b on b.id=e.batch_id left join users u on u.id=e.user_id order by e.date,e.id`);
  const cols = ['date', 'type', 'category', 'grp', 'kind', 'qty', 'amount', 'note', 'recorded_by'], c = v => '"' + String(v ?? '').replace(/"/g, '""') + '"';
  res.set('Content-Type', 'text/csv; charset=utf-8'); res.send('\ufeff' + cols.join(',') + '\n' + rows.map(r => cols.map(k => c(r[k])).join(',')).join('\n'));
}));

function range(p, d) {
  const t = new Date((d || new Date().toISOString().slice(0, 10)) + 'T00:00:00Z'); let a = new Date(t), b = new Date(t);
  if (p === 'week') { a.setUTCDate(t.getUTCDate() - (t.getUTCDay() + 6) % 7); b = new Date(a); b.setUTCDate(a.getUTCDate() + 6); }
  else if (p === 'month') { a = new Date(Date.UTC(t.getUTCFullYear(), t.getUTCMonth(), 1)); b = new Date(Date.UTC(t.getUTCFullYear(), t.getUTCMonth() + 1, 0)); }
  else if (p === 'year') { a = new Date(Date.UTC(t.getUTCFullYear(), 0, 1)); b = new Date(Date.UTC(t.getUTCFullYear(), 11, 31)); }
  const f = x => x.toISOString().slice(0, 10); return [f(a), f(b)];
}
const IN = "('sold','income')", OUT = "('bought','feed','health','expense','planting')";
app.get('/api/report', auth, h(async (req, res) => {
  const p = ['day', 'week', 'month', 'year'].includes(req.query.period) ? req.query.period : 'day';
  const [from, to] = range(p, req.query.date);
  const money = async (a, b) => (await q(`select coalesce(sum(case when type in ${IN} then amount end),0) as income, coalesce(sum(case when type in ${OUT} then amount end),0) as expense from entries where date between $1 and $2`, [a, b]))[0];
  const cur = await money(from, to);
  const pd = new Date(from + 'T00:00:00Z'); pd.setUTCDate(pd.getUTCDate() - 1);
  const [pf, pt] = range(p, pd.toISOString().slice(0, 10)); const prev = await money(pf, pt);
  const S = t => `coalesce(sum(case when e.type='${t}' then e.qty end),0)`;
  const groups = await q(`select coalesce(b.name,'General farm') as name, coalesce(b.kind,'general') as kind,
    coalesce(sum(case when e.type in ${IN} then e.amount end),0) as income, coalesce(sum(case when e.type in ${OUT} then e.amount end),0) as expense,
    ${S('eggs')} as eggs, ${S('milk')} as milk, ${S('harvest')} as harvest, ${S('birth')} as births, ${S('mortality')} as deaths
    from entries e left join batches b on b.id=e.batch_id where e.date between $1 and $2 group by 1,2 order by 3 desc`, [from, to]);
  const cats = await q(`select coalesce(nullif(category,''),type) as cat, case when type in ${IN} then 'in' else 'out' end as flow, sum(amount) as total from entries where amount>0 and type in ('sold','income','bought','feed','health','expense','planting') and date between $1 and $2 group by 1,2 order by total desc`, [from, to]);
  const acts = await q(`select to_char(e.date,'YYYY-MM-DD') as date, e.type, e.category, e.qty, e.amount, e.note, b.name as batch, u.name as who from entries e left join batches b on b.id=e.batch_id left join users u on u.id=e.user_id where e.date between $1 and $2 order by e.date desc, e.id desc limit 200`, [from, to]);
  const staff = await q(`select u.name, count(*) as n from entries e join users u on u.id=e.user_id where e.date between $1 and $2 group by 1 order by 2 desc`, [from, to]);
  res.json({ period: p, from, to, cur, prev, groups, cats, acts, staff });
}));

const port = process.env.PORT || 3000;
init().then(() => app.listen(port, () => console.log('Farm app running on ' + port))).catch(e => { console.error(e); process.exit(1); });
