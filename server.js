const express = require('express'), { Pool } = require('pg'), bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken');
const app = express();
app.use(express.json());
app.use(express.static('public'));
const db = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL ? { rejectUnauthorized: false } : false });
const SECRET = process.env.JWT_SECRET || 'change-this-secret';
const q = (s, p) => db.query(s, p).then(r => r.rows);
const h = f => (req, res) => f(req, res).catch(e => { console.error(e); res.status(500).json({ error: 'Server error' }); });
const TYPES = ['eggs', 'eggs_sold', 'eggs_damaged', 'mortality', 'birth', 'bought', 'sold', 'feed', 'health', 'expense', 'income', 'planting', 'activity', 'harvest', 'milk', 'weight'];
const KIND_OK = k => typeof k === 'string' && k.length > 0;
const IN = "('sold','income','eggs_sold')", OUT = "('bought','feed','health','expense','planting','mortality','eggs_damaged')";
const TODAY = "(now() at time zone 'Africa/Kampala')::date";
const ROLES = ['worker', 'manager'];

async function init() {
  await q(`create table if not exists users(id serial primary key, name text not null, username text unique not null, password_hash text not null, role text not null default 'worker')`);
  await q(`create table if not exists batches(id serial primary key, kind text not null, name text not null, count int not null default 0, notes text)`);
  await q(`create table if not exists entries(id serial primary key, batch_id int references batches(id) on delete set null, type text not null, qty numeric not null default 0, amount numeric not null default 0, note text, date date not null default current_date, user_id int references users(id) on delete set null, created_at timestamptz default now())`);
  await q('alter table entries add column if not exists category text');
  await q(`create table if not exists reminders(id serial primary key, batch_id int references batches(id) on delete cascade, title text not null, due date not null, repeat_days int not null default 0, done boolean not null default false, note text)`);
  await q(`create table if not exists stock(id serial primary key, item text not null, qty numeric not null, batch_id int references batches(id) on delete set null, date date not null default current_date, note text, user_id int references users(id) on delete set null)`);
  await q(`create table if not exists farms(id serial primary key, name text not null)`);
  await q(`create table if not exists user_farms(user_id int references users(id) on delete cascade, farm_id int references farms(id) on delete cascade, primary key(user_id, farm_id))`);
  for (const t of ['batches', 'entries', 'reminders', 'stock']) await q(`alter table ${t} add column if not exists farm_id int references farms(id) on delete cascade`);
  let [f] = await q('select id from farms order by id limit 1');
  if (!f) {
    [f] = await q(`insert into farms(name) values('Farm A') returning id`);
    await q(`insert into user_farms(user_id,farm_id) select id,$1 from users where role<>'owner' on conflict do nothing`, [f.id]);
  }
  for (const t of ['batches', 'entries', 'reminders', 'stock']) await q(`update ${t} set farm_id=$1 where farm_id is null`, [f.id]);
}

const sign = u => jwt.sign({ id: u.id, role: u.role, name: u.name }, SECRET, { expiresIn: '30d' });
const auth = (req, res, next) => {
  try { req.user = jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), SECRET); next(); }
  catch { res.status(401).json({ error: 'Please log in' }); }
};
const owner = (req, res, next) => req.user.role === 'owner' ? next() : res.status(403).json({ error: 'Owner only' });
const mgr = (req, res, next) => req.user.role !== 'worker' ? next() : res.status(403).json({ error: 'Not allowed for your role' });
const scope = async (req, res, next) => {
  try {
    const [u] = await q('select role from users where id=$1', [req.user.id]);
    if (!u) return res.status(401).json({ error: 'Please log in' });
    req.user.role = u.role;
    const all = (u.role === 'owner' ? await q('select id from farms order by id') : await q('select farm_id as id from user_farms where user_id=$1 order by farm_id', [req.user.id])).map(r => r.id);
    if (!all.length) return res.status(403).json({ error: 'You have not been given access to any farm yet. Ask the owner.' });
    req.allFarms = all;
    const hdr = req.headers['x-farm'];
    if (hdr === 'all' && u.role !== 'worker') { req.farms = all; req.farm = null; }
    else { req.farm = all.includes(+hdr) ? +hdr : all[0]; req.farms = [req.farm]; }
    next();
  } catch (e) { console.error(e); res.status(500).json({ error: 'Server error' }); }
};
const one = (req, res) => req.farm ? true : (res.status(400).json({ error: 'Choose one farm (not "All farms") to add records' }), false);
app.use(['/api/farms', '/api/batches', '/api/entries', '/api/summary', '/api/finance', '/api/reminders', '/api/stock', '/api/export', '/api/report'], auth, scope);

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

// ---- farms
app.get('/api/farms', h(async (req, res) => res.json(await q('select id,name from farms where id=any($1) order by id', [req.allFarms || req.farms]))));
app.post('/api/farms', owner, h(async (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 60);
  if (!name) return res.status(400).json({ error: 'Enter a farm name' });
  res.json((await q('insert into farms(name) values($1) returning id,name', [name]))[0]);
}));

app.put('/api/farms/:id', owner, h(async (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 60);
  if (!name) return res.status(400).json({ error: 'Enter a farm name' });
  await q('update farms set name=$1 where id=$2', [name, req.params.id]); res.json({ ok: 1 });
}));

// ---- team
app.get('/api/users', auth, owner, h(async (req, res) => res.json(await q(`select u.id,u.name,u.username,u.role, coalesce(array_agg(uf.farm_id) filter (where uf.farm_id is not null),'{}') as farm_ids from users u left join user_farms uf on uf.user_id=u.id group by u.id order by u.id`))));
app.post('/api/users', auth, owner, h(async (req, res) => {
  const { name, username, password, role, farm_ids } = req.body;
  if (!name || !username || !password || password.length < 6) return res.status(400).json({ error: 'Fill all fields (password 6+ characters)' });
  if (!Array.isArray(farm_ids) || !farm_ids.length) return res.status(400).json({ error: 'Tick at least one farm for this person' });
  try {
    const [u] = await q(`insert into users(name,username,password_hash,role) values($1,$2,$3,$4) returning id`, [name, username.toLowerCase(), await bcrypt.hash(password, 10), ROLES.includes(role) ? role : 'worker']);
    await q('insert into user_farms select $1,id from farms where id=any($2::int[])', [u.id, farm_ids.map(Number)]);
    res.json({ ok: 1 });
  } catch { res.status(400).json({ error: 'Username already taken' }); }
}));
app.put('/api/users/:id/farms', auth, owner, h(async (req, res) => {
  const { role, farm_ids } = req.body;
  if (!Array.isArray(farm_ids) || !farm_ids.length) return res.status(400).json({ error: 'Tick at least one farm' });
  await q(`update users set role=$2 where id=$1 and role<>'owner'`, [req.params.id, ROLES.includes(role) ? role : 'worker']);
  await q('delete from user_farms where user_id=$1', [req.params.id]);
  await q('insert into user_farms select $1,id from farms where id=any($2::int[])', [req.params.id, farm_ids.map(Number)]);
  res.json({ ok: 1 });
}));
app.delete('/api/users/:id', auth, owner, h(async (req, res) => {
  if (+req.params.id === req.user.id) return res.status(400).json({ error: 'You cannot delete yourself' });
  await q('delete from users where id=$1', [req.params.id]); res.json({ ok: 1 });
}));

// ---- groups (animals / crops)
app.get('/api/batches', h(async (req, res) => {
  const r = await q(`select b.id,b.kind,b.name,b.notes,
    b.count + coalesce(sum(case e.type when 'mortality' then -e.qty when 'sold' then -e.qty when 'birth' then e.qty when 'bought' then e.qty else 0 end),0)::int as current,
    coalesce(sum(case e.type when 'eggs' then e.qty when 'eggs_sold' then -e.qty when 'eggs_damaged' then -e.qty else 0 end),0)::int as egg_stock,
    coalesce(sum(case when e.type in ${IN} and e.date >= date_trunc('month', ${TODAY}) then e.amount end),0) as inc,
    coalesce(sum(case when e.type in ${OUT} and e.date >= date_trunc('month', ${TODAY}) then e.amount end),0) as exp,
    (select to_char(min(r.due),'YYYY-MM-DD') from reminders r where r.batch_id=b.id and not r.done) as next_due
    from batches b left join entries e on e.batch_id=b.id where b.farm_id=any($1) group by b.id order by b.kind,b.name`, [req.farms]);
  res.json(req.user.role === 'worker' ? r.map(x => ({ ...x, inc: 0, exp: 0 })) : r);
}));
app.post('/api/batches', owner, h(async (req, res) => {
  if (!one(req, res)) return;
  let { kind, name, count } = req.body;
  kind = String(kind || '').trim().toLowerCase().slice(0, 30);
  if (!KIND_OK(kind) || !name) return res.status(400).json({ error: 'Choose a type and give a name' });
  await q('insert into batches(kind,name,count,farm_id) values($1,$2,$3,$4)', [kind, name, +count || 0, req.farm]); res.json({ ok: 1 });
}));
app.delete('/api/batches/:id', owner, h(async (req, res) => { await q('delete from batches where id=$1 and farm_id=any($2)', [req.params.id, req.farms]); res.json({ ok: 1 }); }));

// ---- records
app.get('/api/entries', h(async (req, res) => res.json(await q(`
  select e.id,e.type,e.category,e.qty,e.amount,e.note,to_char(e.date,'YYYY-MM-DD') as date,b.name as batch,b.kind,u.name as who
  from entries e left join batches b on b.id=e.batch_id left join users u on u.id=e.user_id
  where e.farm_id=any($1) and ($2 or e.user_id=$3) order by e.date desc,e.id desc limit 100`, [req.farms, req.user.role !== 'worker', req.user.id]))));
app.post('/api/entries', h(async (req, res) => {
  if (!one(req, res)) return;
  const { batch_id, type, category, qty, amount, note, date } = req.body;
  if (!TYPES.includes(type)) return res.status(400).json({ error: 'Choose what you are recording' });
  if (batch_id && !(await q('select 1 from batches where id=$1 and farm_id=$2', [batch_id, req.farm])).length) return res.status(400).json({ error: 'That group is not on this farm' });
  await q('insert into entries(batch_id,type,category,qty,amount,note,date,user_id,farm_id) values($1,$2,$3,$4,$5,$6,$7,$8,$9)',
    [batch_id || null, type, category || null, Math.abs(+qty) || 0, Math.abs(+amount) || 0, note || '', date || new Date().toISOString().slice(0, 10), req.user.id, req.farm]);
  res.json({ ok: 1 });
}));
app.delete('/api/entries/:id', owner, h(async (req, res) => { await q('delete from entries where id=$1 and farm_id=any($2)', [req.params.id, req.farms]); res.json({ ok: 1 }); }));

app.get('/api/summary', h(async (req, res) => {
  const f = req.farms, wk = req.user.role === 'worker';
  const [m] = await q(`select coalesce(sum(case when type in ${IN} then amount end),0) as income, coalesce(sum(case when type in ${OUT} then amount end),0) as expense from entries where farm_id=any($1) and date >= date_trunc('month',${TODAY})`, [f]);
  const [w] = await q(`select coalesce(sum(case when type='eggs' then qty end),0) as eggs, coalesce(sum(case when type='mortality' then qty end),0) as deaths, coalesce(sum(case when type='milk' then qty end),0) as milk from entries where farm_id=any($1) and date >= ${TODAY} - 6`, [f]);
  const [t] = await q(`select count(*) filter (where type in ${IN} or type in ${OUT}) as m from entries where farm_id=any($1) and date=${TODAY} and ($2 or user_id=$3)`, [f, !wk, req.user.id]);
  const [rm] = await q(`select count(*) as n from reminders where farm_id=any($1) and not done and due <= ${TODAY} + 2`, [f]);
  res.json({ income: wk ? 0 : +m.income, expense: wk ? 0 : +m.expense, eggs: +w.eggs, deaths: +w.deaths, milk: +w.milk, todayMoney: +t.m, due: +rm.n });
}));

app.get('/api/finance', mgr, h(async (req, res) => res.json(await q(`select coalesce(nullif(category,''),type) as cat, case when type in ${IN} then 'in' else 'out' end as flow, sum(amount) as total from entries where amount>0 and (type in ${IN} or type in ${OUT}) and farm_id=any($1) and date >= date_trunc('month',${TODAY}) group by 1,2 order by total desc`, [req.farms]))));

// ---- reminders
app.get('/api/reminders', h(async (req, res) => res.json(await q(`select r.id,r.title,r.repeat_days,r.note,to_char(r.due,'YYYY-MM-DD') as due,(r.due - ${TODAY}) as days,b.name as batch,b.kind from reminders r left join batches b on b.id=r.batch_id where r.farm_id=any($1) and not r.done order by r.due`, [req.farms]))));
app.post('/api/reminders', mgr, h(async (req, res) => {
  if (!one(req, res)) return;
  const { batch_id, title, due, repeat_days, note } = req.body;
  if (!title || !due) return res.status(400).json({ error: 'Enter what is due and the date' });
  await q('insert into reminders(batch_id,title,due,repeat_days,note,farm_id) values($1,$2,$3,$4,$5,$6)', [batch_id || null, title, due, +repeat_days || 0, note || '', req.farm]); res.json({ ok: 1 });
}));
app.post('/api/reminders/:id/done', h(async (req, res) => {
  const [r] = await q('update reminders set done=true where id=$1 and farm_id=any($2) returning *', [req.params.id, req.farms]);
  if (r && r.repeat_days > 0) await q('insert into reminders(batch_id,title,due,repeat_days,note,farm_id) values($1,$2,$3::date + $4::int,$4,$5,$6)', [r.batch_id, r.title, r.due, r.repeat_days, r.note, r.farm_id]);
  res.json({ ok: 1 });
}));
app.delete('/api/reminders/:id', owner, h(async (req, res) => { await q('delete from reminders where id=$1 and farm_id=any($2)', [req.params.id, req.farms]); res.json({ ok: 1 }); }));

// ---- feed stock
app.get('/api/stock', h(async (req, res) => res.json({
  balances: await q('select item, sum(qty) as bal from stock where farm_id=any($1) group by item order by item', [req.farms]),
  moves: await q(`select s.id,s.item,s.qty,to_char(s.date,'YYYY-MM-DD') as date,s.note,b.name as batch,u.name as who from stock s left join batches b on b.id=s.batch_id left join users u on u.id=s.user_id where s.farm_id=any($1) and ($2 or s.user_id=$3) order by s.date desc,s.id desc limit 50`, [req.farms, req.user.role !== 'worker', req.user.id]) })));
app.post('/api/stock', h(async (req, res) => {
  if (!one(req, res)) return;
  const { item, dir, qty, batch_id, date } = req.body;
  if (!item || !(+qty > 0)) return res.status(400).json({ error: 'Enter the feed name and a quantity' });
  await q('insert into stock(item,qty,batch_id,date,user_id,farm_id) values($1,$2,$3,$4,$5,$6)', [item.trim(), dir === 'used' ? -Math.abs(+qty) : Math.abs(+qty), batch_id || null, date || new Date().toISOString().slice(0, 10), req.user.id, req.farm]); res.json({ ok: 1 });
}));
app.delete('/api/stock/:id', owner, h(async (req, res) => { await q('delete from stock where id=$1 and farm_id=any($2)', [req.params.id, req.farms]); res.json({ ok: 1 }); }));

app.get('/api/export', owner, h(async (req, res) => {
  const rows = await q(`select to_char(e.date,'YYYY-MM-DD') as date,f.name as farm,e.type,e.category,b.name as grp,b.kind,e.qty,e.amount,e.note,u.name as recorded_by from entries e left join farms f on f.id=e.farm_id left join batches b on b.id=e.batch_id left join users u on u.id=e.user_id where e.farm_id=any($1) order by e.date,e.id`, [req.farms]);
  const cols = ['date', 'farm', 'type', 'category', 'grp', 'kind', 'qty', 'amount', 'note', 'recorded_by'], c = v => '"' + String(v ?? '').replace(/"/g, '""') + '"';
  res.set('Content-Type', 'text/csv; charset=utf-8'); res.send('\ufeff' + cols.join(',') + '\n' + rows.map(r => cols.map(k => c(r[k])).join(',')).join('\n'));
}));

// ---- reports (owner and managers)
function range(p, d) {
  const t = new Date((d || new Date().toISOString().slice(0, 10)) + 'T00:00:00Z'); let a = new Date(t), b = new Date(t);
  if (p === 'week') { a.setUTCDate(t.getUTCDate() - (t.getUTCDay() + 6) % 7); b = new Date(a); b.setUTCDate(a.getUTCDate() + 6); }
  else if (p === 'month') { a = new Date(Date.UTC(t.getUTCFullYear(), t.getUTCMonth(), 1)); b = new Date(Date.UTC(t.getUTCFullYear(), t.getUTCMonth() + 1, 0)); }
  else if (p === 'year') { a = new Date(Date.UTC(t.getUTCFullYear(), 0, 1)); b = new Date(Date.UTC(t.getUTCFullYear(), 11, 31)); }
  const f = x => x.toISOString().slice(0, 10); return [f(a), f(b)];
}
app.get('/api/report', mgr, h(async (req, res) => {
  const p = ['day', 'week', 'month', 'year'].includes(req.query.period) ? req.query.period : 'day';
  const [from, to] = range(p, req.query.date), F = req.farms;
  const money = async (a, b) => (await q(`select coalesce(sum(case when type in ${IN} then amount end),0) as income, coalesce(sum(case when type in ${OUT} then amount end),0) as expense from entries where date between $1 and $2 and farm_id=any($3)`, [a, b, F]))[0];
  const cur = await money(from, to);
  const pd = new Date(from + 'T00:00:00Z'); pd.setUTCDate(pd.getUTCDate() - 1);
  const [pf, pt] = range(p, pd.toISOString().slice(0, 10)); const prev = await money(pf, pt);
  const S = t => `coalesce(sum(case when e.type='${t}' then e.qty end),0)`;
  const groups = await q(`select coalesce(b.name,'General farm') as name, coalesce(b.kind,'general') as kind, f.name as farm,
    coalesce(sum(case when e.type in ${IN} then e.amount end),0) as income, coalesce(sum(case when e.type in ${OUT} then e.amount end),0) as expense,
    ${S('eggs')} as eggs, ${S('milk')} as milk, ${S('harvest')} as harvest, ${S('birth')} as births, ${S('mortality')} as deaths
    from entries e join farms f on f.id=e.farm_id left join batches b on b.id=e.batch_id where e.date between $1 and $2 and e.farm_id=any($3)
    group by b.id,b.name,b.kind,f.id,f.name order by 4 desc`, [from, to, F]);
  const cats = await q(`select coalesce(nullif(category,''),type) as cat, case when type in ${IN} then 'in' else 'out' end as flow, sum(amount) as total from entries where amount>0 and (type in ${IN} or type in ${OUT}) and date between $1 and $2 and farm_id=any($3) group by 1,2 order by total desc`, [from, to, F]);
  const acts = await q(`select to_char(e.date,'YYYY-MM-DD') as date, e.type, e.category, e.qty, e.amount, e.note, b.name as batch, u.name as who from entries e left join batches b on b.id=e.batch_id left join users u on u.id=e.user_id where e.date between $1 and $2 and e.farm_id=any($3) order by e.date desc, e.id desc limit 200`, [from, to, F]);
  const staff = await q(`select u.name, count(*) as n from entries e join users u on u.id=e.user_id where e.date between $1 and $2 and e.farm_id=any($3) group by 1 order by 2 desc`, [from, to, F]);
  res.json({ period: p, from, to, cur, prev, groups, cats, acts, staff });
}));

const port = process.env.PORT || 3000;
init().then(() => app.listen(port, () => console.log('Farm app running on ' + port))).catch(e => { console.error(e); process.exit(1); });
