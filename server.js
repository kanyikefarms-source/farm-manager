const express = require('express'), { Pool } = require('pg'), bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken');
const app = express();
app.set('trust proxy', 1);
const fails = {};
const fk = req => req.ip + ':' + String((req.body && req.body.username) || '').toLowerCase();
const blocked = req => { const f = fails[fk(req)]; return f && f.n >= 10 && Date.now() - f.t < 9e5; };
const noteFail = req => { const f = fails[fk(req)] = fails[fk(req)] || { n: 0, t: 0 }; if (Date.now() - f.t > 9e5) f.n = 0; f.n++; f.t = Date.now(); };
app.use(express.json());
app.use(express.static('public'));
const db = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL ? { rejectUnauthorized: false } : false });
if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 16) { console.error('STOP: set a JWT_SECRET variable (16+ random characters) in Railway, then redeploy.'); process.exit(1); }
const SECRET = process.env.JWT_SECRET;
const q = (s, p) => db.query(s, p).then(r => r.rows);
const h = f => (req, res) => f(req, res).catch(e => { console.error(e); res.status(500).json({ error: 'Server error' }); });
const TYPES = ['eggs', 'eggs_sold', 'eggs_damaged', 'eggs_used', 'count', 'missing', 'found', 'mortality', 'birth', 'bought', 'sold', 'feed', 'health', 'expense', 'income', 'planting', 'activity', 'harvest', 'milk', 'weight'];
const KIND_OK = k => typeof k === 'string' && k.length > 0;
const IN = "('sold','income','eggs_sold')", OUT = "('bought','feed','health','expense','planting','mortality','eggs_damaged','missing')";
const TODAY = "(now() at time zone 'Africa/Kampala')::date";
const ROLES = ['worker', 'manager'];
const kday = () => new Date(Date.now() + 3 * 3600e3).toISOString().slice(0, 10);
const yday = () => new Date(Date.now() + 3 * 3600e3 - 864e5).toISOString().slice(0, 10);
const audit = (req, action, detail) => q('insert into audit(user_id,action,detail) values($1,$2,$3)', [req.user.id, action, detail]);
const dateErr = (req, d) => !/^\d{4}-\d{2}-\d{2}$/.test(d || '') ? 'Check the date' : d > kday() ? 'You cannot use a future date' : req.user.role === 'worker' && d < yday() ? 'Workers can only record for today or yesterday' : null;
async function expected(batch, excl) {
  const [r] = await q(`select b.count + coalesce(sum(case e.type when 'mortality' then -e.qty when 'sold' then -e.qty when 'missing' then -e.qty when 'birth' then e.qty when 'bought' then e.qty when 'found' then e.qty else 0 end),0) as cur,
    coalesce(sum(case e.type when 'eggs' then e.qty when 'eggs_sold' then -e.qty when 'eggs_damaged' then -e.qty when 'eggs_used' then -e.qty else 0 end),0) as eggs
    from batches b left join entries e on e.batch_id=b.id and not e.voided and e.id is distinct from $2::int where b.id=$1 group by b.id`, [batch, excl || null]);
  return { cur: +r.cur, eggs: +r.eggs };
}
async function feedLeft(entryId, farm, newQty) {
  const [s] = await q('select item from stock where entry_id=$1', [entryId]);
  if (!s) return 0;
  const [b] = await q('select coalesce(sum(qty),0) as bal from stock where not voided and lower(item)=lower($1) and farm_id=$2 and entry_id is distinct from $3', [s.item, farm, entryId]);
  return +b.bal + newQty;
}
async function afterCount(req, e) {
  if (req.user.role === 'owner' || !e.batch_id || !['sold', 'mortality', 'birth', 'bought'].includes(e.type)) return false;
  return (await q(`select 1 from entries where batch_id=$1 and type='count' and not voided and date >= $2::date limit 1`, [e.batch_id, e.d])).length > 0;
}
const GROUP_TYPES = ['sold', 'mortality', 'missing', 'found', 'birth', 'bought', 'eggs', 'eggs_sold', 'eggs_damaged', 'eggs_used'];
async function validate(req, { batch_id, type, qty, amount, date }, excl) {
  const de = dateErr(req, date); if (de) return de;
  if (!(+qty >= 0 && +qty <= 1e7 && +amount >= 0 && +amount <= 1e10)) return 'Check the numbers you entered';
  if (!GROUP_TYPES.includes(type)) return null;
  if (!batch_id) return 'Choose which animals this is for';
  if (!(+qty > 0)) return 'Enter a quantity greater than 0';
  const x = await expected(batch_id, excl);
  if (['sold', 'mortality', 'missing'].includes(type)) { if (!Number.isInteger(+qty)) return 'Enter a whole number of animals'; if (+qty > x.cur) return `Only ${x.cur} in this group, but you entered ${+qty}`; }
  if (['eggs_sold', 'eggs_damaged', 'eggs_used'].includes(type) && +qty > x.eggs) return `Only ${x.eggs} eggs in stock, but you entered ${+qty}`;
  return null;
}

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
  await q('alter table entries add column if not exists voided boolean not null default false');
  await q('alter table entries add column if not exists void_reason text');
  await q('alter table entries add column if not exists edited boolean not null default false');
  await q('alter table entries add column if not exists req_id text');
  await q('create unique index if not exists entries_req on entries(req_id)');
  await q('alter table stock add column if not exists req_id text');
  await q('alter table stock add column if not exists entry_id int');
  await q('alter table stock add column if not exists voided boolean not null default false');
  await q('alter table users add column if not exists active boolean not null default true');
  await q('alter table entries add column if not exists pending_amount numeric not null default 0');
  await q('alter table batches add column if not exists area numeric');
  await q('alter table batches add column if not exists unit text');
  await q('alter table batches add column if not exists planted date');
  await q('alter table batches add column if not exists expected date');
  await q(`create table if not exists animals(id serial primary key, batch_id int references batches(id) on delete cascade, farm_id int references farms(id) on delete cascade, tag text not null, name text, sex text, dob date, mother text, status text not null default 'active', notes text, created_at timestamptz default now())`);
  await q('create unique index if not exists animals_tag on animals(farm_id, lower(tag))');
  await q('create table if not exists animal_events(id serial primary key, animal_id int references animals(id) on delete cascade, type text not null, date date not null, value numeric, note text, user_id int references users(id) on delete set null, voided boolean not null default false)');
  await q('create table if not exists audit(id serial primary key, user_id int references users(id) on delete set null, action text not null, detail text, at timestamptz default now())');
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
    const [u] = await q('select role,active from users where id=$1', [req.user.id]);
    if (!u || !u.active) return res.status(401).json({ error: 'Please log in' });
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
app.use(['/api/count', '/api/pending', '/api/animals', '/api/farms', '/api/batches', '/api/entries', '/api/summary', '/api/finance', '/api/reminders', '/api/stock', '/api/export', '/api/report'], auth, scope);

app.get('/api/setup', h(async (req, res) => res.json({ needsSetup: (await q('select 1 from users limit 1')).length === 0 })));
app.post('/api/register-owner', h(async (req, res) => {
  if ((await q('select 1 from users limit 1')).length) return res.status(403).json({ error: 'Already set up' });
  const { name, username, password } = req.body;
  if (!name || !username || !password || password.length < 6) return res.status(400).json({ error: 'Fill all fields (password 6+ characters)' });
  const [u] = await q(`insert into users(name,username,password_hash,role) values($1,$2,$3,'owner') returning *`, [name, username.toLowerCase(), await bcrypt.hash(password, 10)]);
  res.json({ token: sign(u), user: { name: u.name, role: u.role } });
}));
app.post('/api/login', h(async (req, res) => {
  if (blocked(req)) return res.status(429).json({ error: 'Too many wrong tries. Wait 15 minutes and try again.' });
  const [u] = await q('select * from users where username=$1', [(req.body.username || '').toLowerCase()]);
  if (!u || !u.active || !(await bcrypt.compare(req.body.password || '', u.password_hash))) { noteFail(req); return res.status(401).json({ error: 'Wrong username or password' }); }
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
app.get('/api/users', auth, owner, h(async (req, res) => res.json(await q(`select u.id,u.name,u.username,u.role,u.active, coalesce(array_agg(uf.farm_id) filter (where uf.farm_id is not null),'{}') as farm_ids from users u left join user_farms uf on uf.user_id=u.id group by u.id order by u.id`))));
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
  await audit(req, 'access change', `User id ${req.params.id}: role ${role}, farms ${farm_ids.join(',')}`);
  res.json({ ok: 1 });
}));
app.put('/api/users/:id/active', auth, owner, h(async (req, res) => {
  if (+req.params.id === req.user.id) return res.status(400).json({ error: 'You cannot switch off your own login' });
  await q(`update users set active=$2 where id=$1 and role<>'owner'`, [req.params.id, !!req.body.active]);
  await audit(req, req.body.active ? 'login switched on' : 'login switched off', 'User id ' + req.params.id); res.json({ ok: 1 });
}));
app.post('/api/users/:id/password', auth, owner, h(async (req, res) => {
  const p = String(req.body.password || ''); if (p.length < 6) return res.status(400).json({ error: 'Password needs 6+ characters' });
  await q('update users set password_hash=$2 where id=$1', [req.params.id, await bcrypt.hash(p, 10)]);
  await audit(req, 'password reset', 'User id ' + req.params.id); res.json({ ok: 1 });
}));
app.get('/api/audit', auth, owner, h(async (req, res) => res.json(await q(`select to_char(a.at at time zone 'Africa/Kampala','YYYY-MM-DD HH24:MI') as at,a.action,a.detail,u.name as who from audit a left join users u on u.id=a.user_id order by a.id desc limit 100`))));

// ---- groups (animals / crops)
app.get('/api/batches', h(async (req, res) => {
  const r = await q(`select b.id,b.kind,b.name,b.notes,b.area,b.unit,to_char(b.planted,'YYYY-MM-DD') as planted,to_char(b.expected,'YYYY-MM-DD') as expected,
    b.count + coalesce(sum(case e.type when 'mortality' then -e.qty when 'sold' then -e.qty when 'birth' then e.qty when 'bought' then e.qty when 'missing' then -e.qty when 'found' then e.qty else 0 end),0)::int as current,
    coalesce(sum(case e.type when 'eggs' then e.qty when 'eggs_sold' then -e.qty when 'eggs_damaged' then -e.qty when 'eggs_used' then -e.qty else 0 end),0)::int as egg_stock,
    coalesce(sum(case when e.type='harvest' then e.qty else 0 end),0) as harvested,
    coalesce(sum(case when e.type in ${IN} and e.date >= date_trunc('month', ${TODAY}) then e.amount end),0) as inc,
    coalesce(sum(case when e.type in ${OUT} and e.date >= date_trunc('month', ${TODAY}) then e.amount end),0) as exp,
    (select to_char(min(r.due),'YYYY-MM-DD') from reminders r where r.batch_id=b.id and not r.done) as next_due, (select to_char(max(e2.date),'YYYY-MM-DD') from entries e2 where e2.batch_id=b.id and e2.type='count' and not e2.voided) as last_count
    from batches b left join entries e on e.batch_id=b.id and not e.voided where b.farm_id=any($1) group by b.id order by b.kind,b.name`, [req.farms]);
  res.json(req.user.role === 'worker' ? r.map(x => ({ ...x, inc: 0, exp: 0 })) : r);
}));
app.post('/api/batches', owner, h(async (req, res) => {
  if (!one(req, res)) return;
  let { kind, name, count, area, unit, planted, expected } = req.body;
  kind = String(kind || '').trim().toLowerCase().slice(0, 30);
  if (!KIND_OK(kind) || !name) return res.status(400).json({ error: 'Choose a type and give a name' });
  const dt = d => /^\d{4}-\d{2}-\d{2}$/.test(d || '') ? d : null, crop = kind === 'crop';
  const [nb] = await q('insert into batches(kind,name,count,farm_id,area,unit,planted,expected) values($1,$2,$3,$4,$5,$6,$7,$8) returning id', [kind, String(name).slice(0, 60), +count || 0, req.farm, crop && +area > 0 ? +area : null, crop ? String(unit || 'kg').slice(0, 20) : null, crop ? dt(planted) : null, crop ? dt(expected) : null]);
  if (crop && dt(expected)) await q('insert into reminders(batch_id,title,due,repeat_days,note,farm_id) values($1,$2,$3,0,$4,$5)', [nb.id, 'Harvest due: ' + String(name).slice(0, 40), expected, '', req.farm]);
  res.json({ ok: 1 });
}));
app.put('/api/batches/:id', owner, h(async (req, res) => {
  const dt = d => /^\d{4}-\d{2}-\d{2}$/.test(d || '') ? d : null, b = req.body;
  await q(`update batches set area=$2,unit=$3,planted=$4,expected=$5 where id=$1 and farm_id=any($6) and kind='crop'`, [req.params.id, +b.area > 0 ? +b.area : null, String(b.unit || 'kg').slice(0, 20), dt(b.planted), dt(b.expected), req.farms]);
  if (dt(b.expected)) {
    const u = await q(`update reminders set due=$2 where batch_id=$1 and title like 'Harvest due:%' and not done returning id`, [req.params.id, b.expected]);
    if (!u.length) { const [bn] = await q('select name from batches where id=$1', [req.params.id]); if (bn) await q('insert into reminders(batch_id,title,due,repeat_days,note,farm_id) values($1,$2,$3,0,$4,$5)', [req.params.id, 'Harvest due: ' + bn.name.slice(0, 40), b.expected, '', req.farm]); }
  }
  await audit(req, 'crop details', 'Batch id ' + req.params.id); res.json({ ok: 1 });
}));
app.delete('/api/batches/:id', owner, h(async (req, res) => { await q('delete from batches where id=$1 and farm_id=any($2)', [req.params.id, req.farms]); res.json({ ok: 1 }); }));

// ---- records
app.get('/api/entries', h(async (req, res) => res.json(await q(`
  select e.id,e.type,e.category,e.qty,e.amount,e.note,to_char(e.date,'YYYY-MM-DD') as date,e.voided,e.void_reason,e.edited,e.pending_amount,
    ($2 or (e.user_id=$3 and e.created_at > now() - interval '24 hours')) as can_fix,b.name as batch,b.kind,u.name as who
  from entries e left join batches b on b.id=e.batch_id left join users u on u.id=e.user_id
  where e.farm_id=any($1) and ($2 or e.user_id=$3) order by e.date desc,e.id desc limit 100`, [req.farms, req.user.role !== 'worker', req.user.id]))));
app.post('/api/entries', h(async (req, res) => {
  if (!one(req, res)) return;
  const { batch_id, type, category, qty, amount, note, req_id } = req.body, date = req.body.date || kday();
  if (!TYPES.includes(type) || ['count', 'missing', 'found'].includes(type)) return res.status(400).json({ error: 'Choose what you are recording' });
  if (type === 'feed') return res.status(400).json({ error: 'Record feed purchases from the Money tab or the Feed stock tab' });
  if (req_id && (await q('select 1 from entries where req_id=$1', [req_id])).length) return res.json({ ok: 1 });
  if (batch_id && !(await q('select 1 from batches where id=$1 and farm_id=$2', [batch_id, req.farm])).length) return res.status(400).json({ error: 'That group is not on this farm' });
  const err = await validate(req, { batch_id, type, qty, amount, date }, 0);
  if (err) return res.status(400).json({ error: err });
  const amt = Math.abs(+amount) || 0, wk = req.user.role === 'worker';
  await q('insert into entries(batch_id,type,category,qty,amount,pending_amount,note,date,user_id,farm_id,req_id) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)',
    [batch_id || null, type, category || null, Math.abs(+qty) || 0, wk ? 0 : amt, wk ? amt : 0, note || '', date, req.user.id, req.farm, req_id || null]);
  res.json({ ok: 1 });
}));
const getFixable = (req) => q(`select *, to_char(date,'YYYY-MM-DD') as d, ($4 or (user_id=$3 and created_at > now() - interval '24 hours')) as can from entries where id=$1 and farm_id=any($2)`, [req.params.id, req.farms, req.user.id, req.user.role !== 'worker']);
app.put('/api/entries/:id', h(async (req, res) => {
  const [e] = await getFixable(req);
  if (!e || e.voided) return res.status(404).json({ error: 'Entry not found' });
  if (!e.can) return res.status(403).json({ error: 'You can only fix your own entries within 24 hours' });
  if (await afterCount(req, e)) return res.status(403).json({ error: 'A weekly count was done after this entry, so only the owner can change it.' });
  const reason = String(req.body.reason || '').trim();
  if (reason.length < 3) return res.status(400).json({ error: 'Give a reason for the change' });
  const blank = v => v === '' || v == null;
  const n = { batch_id: e.batch_id, type: e.type, qty: blank(req.body.qty) ? e.qty : req.body.qty, amount: blank(req.body.amount) ? e.amount : req.body.amount, date: req.body.date || e.d };
  const err = await validate(req, n, e.id); if (err) return res.status(400).json({ error: err });
  if (e.batch_id && ['birth', 'bought', 'found', 'eggs'].includes(e.type)) {
    const x = await expected(e.batch_id, e.id), nq = Math.abs(+n.qty);
    if ((e.type === 'eggs' ? x.eggs : x.cur) + nq < 0) return res.status(400).json({ error: 'That number is too low, because later records already used it. Void those first.' });
  }
  if (e.type === 'feed' && (await feedLeft(e.id, e.farm_id, Math.abs(+n.qty))) < 0) return res.status(400).json({ error: 'Some of this feed was already used, so the amount cannot go that low.' });
  const pend = req.user.role === 'worker' && Math.abs(+n.amount) !== +e.amount;
  await q('update entries set qty=$2,amount=$3,date=$4,edited=true,pending_amount=$5 where id=$1', [e.id, Math.abs(+n.qty), pend ? +e.amount : Math.abs(+n.amount), n.date, pend ? Math.abs(+n.amount) : 0]);
  await q('update stock set qty=$2 where entry_id=$1', [e.id, Math.abs(+n.qty)]);
  await audit(req, 'edit', `${e.type}: qty ${+e.qty} to ${+n.qty}, amount ${+e.amount} to ${+n.amount}, date ${e.d} to ${n.date}. Reason: ${reason}`);
  res.json({ ok: 1 });
}));
app.post('/api/entries/:id/void', h(async (req, res) => {
  const [e] = await getFixable(req);
  if (!e || e.voided) return res.status(404).json({ error: 'Entry not found' });
  if (!e.can) return res.status(403).json({ error: 'You can only fix your own entries within 24 hours' });
  if (await afterCount(req, e)) return res.status(403).json({ error: 'A weekly count was done after this entry, so only the owner can change it.' });
  const reason = String(req.body.reason || '').trim();
  if (reason.length < 3) return res.status(400).json({ error: 'Give a reason for voiding' });
  if (e.type === 'feed' && (await feedLeft(e.id, e.farm_id, 0)) < 0) return res.status(400).json({ error: 'Some of this feed was already used, so this purchase cannot be voided.' });
  if (e.batch_id && ['birth', 'bought', 'found', 'eggs'].includes(e.type)) {
    const x = await expected(e.batch_id, e.id);
    if (x.cur < 0 || x.eggs < 0) return res.status(400).json({ error: 'Cannot void this, because later records depend on it. Void those first.' });
  }
  await q('update entries set voided=true, void_reason=$2 where id=$1', [e.id, reason]);
  await q('update stock set voided=true where entry_id=$1', [e.id]);
  await audit(req, 'void', `${e.type}: qty ${+e.qty}, amount ${+e.amount}, date ${e.d}. Reason: ${reason}`);
  res.json({ ok: 1 });
}));
app.post('/api/count', h(async (req, res) => {
  if (!one(req, res)) return;
  const counts = Array.isArray(req.body.counts) ? req.body.counts : [], gaps = [], rid = req.body.req_id || ('c' + Date.now()), d = kday();
  for (const c of counts) {
    const n = +c.counted;
    if (!Number.isInteger(n) || n < 0 || n > 1e6) return res.status(400).json({ error: 'Counts must be whole numbers' });
    const [b] = await q(`select id,name from batches where id=$1 and farm_id=$2 and kind<>'crop'`, [c.batch_id, req.farm]); if (!b) continue;
    const key = rid + ':' + b.id;
    if ((await q('select 1 from entries where req_id=$1', [key + 'c'])).length) continue;
    const x = await expected(b.id, 0), diff = n - x.cur;
    await q(`insert into entries(batch_id,type,qty,note,date,user_id,farm_id,req_id) values($1,'count',$2,$3,$4,$5,$6,$7)`, [b.id, n, 'Expected ' + x.cur, d, req.user.id, req.farm, key + 'c']);
    if (diff !== 0) await q(`insert into entries(batch_id,type,qty,note,date,user_id,farm_id,req_id) values($1,$2,$3,$4,$5,$6,$7,$8)`, [b.id, diff < 0 ? 'missing' : 'found', Math.abs(diff), `Weekly count: expected ${x.cur}, counted ${n}`, d, req.user.id, req.farm, key + 'm']);
    gaps.push({ name: b.name, expected: x.cur, counted: n, diff });
  }
  res.json({ gaps: gaps.filter(g => g.diff !== 0) });
}));

app.get('/api/summary', h(async (req, res) => {
  const f = req.farms, wk = req.user.role === 'worker';
  const [m] = await q(`select coalesce(sum(case when type in ${IN} then amount end),0) as income, coalesce(sum(case when type in ${OUT} then amount end),0) as expense from entries where not voided and farm_id=any($1) and date >= date_trunc('month',${TODAY})`, [f]);
  const [w] = await q(`select coalesce(sum(case when type='eggs' then qty end),0) as eggs, coalesce(sum(case when type='mortality' then qty end),0) as deaths, coalesce(sum(case when type='milk' then qty end),0) as milk from entries where not voided and farm_id=any($1) and date >= ${TODAY} - 6`, [f]);
  const [t] = await q(`select count(*) filter (where type in ${IN} or type in ${OUT}) as m from entries where not voided and farm_id=any($1) and date=${TODAY} and ($2 or user_id=$3)`, [f, !wk, req.user.id]);
  const [rm] = await q(`select count(*) as n from reminders where farm_id=any($1) and not done and due <= ${TODAY} + 2`, [f]);
  const rec = await q(`select distinct batch_id from entries where not voided and farm_id=any($1) and date=${TODAY} and batch_id is not null`, [f]);
  const pendN = req.user.role === 'worker' ? 0 : +(await q('select count(*) as n from entries where pending_amount>0 and not voided and farm_id=any($1)', [f]))[0].n;
  res.json({ pending: pendN, recorded: rec.map(x => x.batch_id), income: wk ? 0 : +m.income, expense: wk ? 0 : +m.expense, eggs: +w.eggs, deaths: +w.deaths, milk: +w.milk, todayMoney: +t.m, due: +rm.n });
}));

app.get('/api/finance', mgr, h(async (req, res) => res.json(await q(`select coalesce(nullif(category,''),type) as cat, case when type in ${IN} then 'in' else 'out' end as flow, sum(amount) as total from entries where not voided and amount>0 and (type in ${IN} or type in ${OUT}) and farm_id=any($1) and date >= date_trunc('month',${TODAY}) group by 1,2 order by total desc`, [req.farms]))));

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

// ---- feed stock (a purchase creates the expense and the stock together)
app.get('/api/stock', h(async (req, res) => res.json({
  balances: await q('select min(item) as item, sum(qty) as bal from stock where not voided and farm_id=any($1) group by lower(item) order by 1', [req.farms]),
  moves: await q(`select s.id,s.item,s.qty,to_char(s.date,'YYYY-MM-DD') as date,s.note,b.name as batch,u.name as who from stock s left join batches b on b.id=s.batch_id left join users u on u.id=s.user_id where not s.voided and s.farm_id=any($1) and ($2 or s.user_id=$3) order by s.date desc,s.id desc limit 50`, [req.farms, req.user.role !== 'worker', req.user.id]) })));
app.post('/api/stock', h(async (req, res) => {
  if (!one(req, res)) return;
  const { item, dir, qty, amount, batch_id, note, req_id } = req.body, date = req.body.date || kday(), name = String(item || '').trim().slice(0, 60);
  if (!name || !(+qty > 0)) return res.status(400).json({ error: 'Enter the feed name and a quantity' });
  if (req_id && (await q('select 1 from stock where req_id=$1', [req_id])).length) return res.json({ ok: 1 });
  const de = dateErr(req, date); if (de) return res.status(400).json({ error: de });
  if (batch_id && !(await q('select 1 from batches where id=$1 and farm_id=$2', [batch_id, req.farm])).length) return res.status(400).json({ error: 'That group is not on this farm' });
  if (dir === 'used') {
    const [b] = await q('select coalesce(sum(qty),0) as bal from stock where not voided and lower(item)=lower($1) and farm_id=$2', [name, req.farm]);
    if (+qty > +b.bal) return res.status(400).json({ error: `Only ${+b.bal} of that feed in stock` });
    await q('insert into stock(item,qty,batch_id,date,user_id,farm_id,req_id) values($1,$2,$3,$4,$5,$6,$7)', [name, -Math.abs(+qty), batch_id || null, date, req.user.id, req.farm, req_id || null]);
  } else {
    if (!(+amount > 0)) return res.status(400).json({ error: 'Enter the cost paid, so the expense is recorded too' });
    const wk = req.user.role === 'worker';
    const [en] = await q(`insert into entries(batch_id,type,category,qty,amount,pending_amount,note,date,user_id,farm_id,req_id) values($1,'feed','Feed',$2,$3,$9,$4,$5,$6,$7,$8) returning id`, [batch_id || null, Math.abs(+qty), wk ? 0 : Math.abs(+amount), name + (note ? ' - ' + note : ''), date, req.user.id, req.farm, req_id ? 'e' + req_id : null, wk ? Math.abs(+amount) : 0]);
    await q('insert into stock(item,qty,batch_id,date,user_id,farm_id,req_id,entry_id) values($1,$2,$3,$4,$5,$6,$7,$8)', [name, Math.abs(+qty), batch_id || null, date, req.user.id, req.farm, req_id || null, en.id]);
  }
  res.json({ ok: 1 });
}));
app.delete('/api/stock/:id', owner, h(async (req, res) => { await q('delete from stock where id=$1 and farm_id=any($2) and entry_id is null', [req.params.id, req.farms]); res.json({ ok: 1 }); }));

app.get('/api/export', owner, h(async (req, res) => {
  const rows = await q(`select to_char(e.date,'YYYY-MM-DD') as date,f.name as farm,e.type,e.category,b.name as grp,b.kind,e.qty,e.amount,e.note,e.voided,e.void_reason,u.name as recorded_by from entries e left join farms f on f.id=e.farm_id left join batches b on b.id=e.batch_id left join users u on u.id=e.user_id where e.farm_id=any($1) order by e.date,e.id`, [req.farms]);
  const cols = ['date', 'farm', 'type', 'category', 'grp', 'kind', 'qty', 'amount', 'note', 'voided', 'void_reason', 'recorded_by'], c = v => '"' + String(v ?? '').replace(/"/g, '""') + '"';
  res.set('Content-Type', 'text/csv; charset=utf-8'); res.send('\ufeff' + cols.join(',') + '\n' + rows.map(r => cols.map(k => c(r[k])).join(',')).join('\n'));
}));

// ---- reports (owner and managers)
function range(p, d) {
  const t = new Date((d || kday()) + 'T00:00:00Z'); let a = new Date(t), b = new Date(t);
  if (p === 'week') { a.setUTCDate(t.getUTCDate() - (t.getUTCDay() + 6) % 7); b = new Date(a); b.setUTCDate(a.getUTCDate() + 6); }
  else if (p === 'month') { a = new Date(Date.UTC(t.getUTCFullYear(), t.getUTCMonth(), 1)); b = new Date(Date.UTC(t.getUTCFullYear(), t.getUTCMonth() + 1, 0)); }
  else if (p === 'year') { a = new Date(Date.UTC(t.getUTCFullYear(), 0, 1)); b = new Date(Date.UTC(t.getUTCFullYear(), 11, 31)); }
  const f = x => x.toISOString().slice(0, 10); return [f(a), f(b)];
}
app.get('/api/report', mgr, h(async (req, res) => {
  const p = ['day', 'week', 'month', 'year'].includes(req.query.period) ? req.query.period : 'day';
  const [from, to] = range(p, req.query.date), F = req.farms;
  const money = async (a, b) => (await q(`select coalesce(sum(case when type in ${IN} then amount end),0) as income, coalesce(sum(case when type in ${OUT} then amount end),0) as expense from entries where not voided and date between $1 and $2 and farm_id=any($3)`, [a, b, F]))[0];
  const cur = await money(from, to);
  const pd = new Date(from + 'T00:00:00Z'); pd.setUTCDate(pd.getUTCDate() - 1);
  const [pf, pt] = range(p, pd.toISOString().slice(0, 10)); const prev = await money(pf, pt);
  const S = t => `coalesce(sum(case when e.type='${t}' then e.qty end),0)`;
  const groups = await q(`select coalesce(b.name,'General farm') as name, coalesce(b.kind,'general') as kind, f.name as farm,
    coalesce(sum(case when e.type in ${IN} then e.amount end),0) as income, coalesce(sum(case when e.type in ${OUT} then e.amount end),0) as expense,
    ${S('eggs')} as eggs, ${S('milk')} as milk, ${S('harvest')} as harvest, ${S('birth')} as births, ${S('mortality')} as deaths
    from entries e join farms f on f.id=e.farm_id left join batches b on b.id=e.batch_id where not e.voided and e.date between $1 and $2 and e.farm_id=any($3)
    group by b.id,b.name,b.kind,f.id,f.name order by 4 desc`, [from, to, F]);
  const cats = await q(`select coalesce(nullif(category,''),type) as cat, case when type in ${IN} then 'in' else 'out' end as flow, sum(amount) as total from entries where not voided and amount>0 and (type in ${IN} or type in ${OUT}) and date between $1 and $2 and farm_id=any($3) group by 1,2 order by total desc`, [from, to, F]);
  const acts = await q(`select to_char(e.date,'YYYY-MM-DD') as date, e.type, e.category, e.qty, e.amount, e.note, b.name as batch, u.name as who from entries e left join batches b on b.id=e.batch_id left join users u on u.id=e.user_id where not e.voided and e.date between $1 and $2 and e.farm_id=any($3) order by e.date desc, e.id desc limit 200`, [from, to, F]);
  const staff = await q(`select u.name, count(*) as n from entries e join users u on u.id=e.user_id where not e.voided and e.date between $1 and $2 and e.farm_id=any($3) group by 1 order by 2 desc`, [from, to, F]);
  res.json({ period: p, from, to, cur, prev, groups, cats, acts, staff });
}));

// ---- approvals for money entered by workers
app.get('/api/pending', mgr, h(async (req, res) => res.json(await q(`select e.id,e.type,e.qty,e.pending_amount as amount,e.note,to_char(e.date,'YYYY-MM-DD') as date,b.name as batch,u.name as who from entries e left join batches b on b.id=e.batch_id left join users u on u.id=e.user_id where e.pending_amount>0 and not e.voided and e.farm_id=any($1) order by e.date desc,e.id desc`, [req.farms]))));
app.post('/api/pending/:id/:act', mgr, h(async (req, res) => {
  const ok = req.params.act === 'approve';
  if (!ok && req.params.act !== 'reject') return res.sendStatus(404);
  const [e] = await q(ok ? 'update entries set amount=pending_amount, pending_amount=0 where id=$1 and pending_amount>0 and not voided and farm_id=any($2) returning type,pending_amount,amount' : 'update entries set pending_amount=0 where id=$1 and pending_amount>0 and farm_id=any($2) returning type', [req.params.id, req.farms]);
  if (!e) return res.status(404).json({ error: 'Nothing to approve' });
  await audit(req, ok ? 'money approved' : 'money rejected', `Entry id ${req.params.id}` + (ok ? `, UGX ${+e.amount}` : ''));
  res.json({ ok: 1 });
}));

// ---- individual animals (goats and sheep)
const okDate = d => /^\d{4}-\d{2}-\d{2}$/.test(d || '') ? d : null;
app.get('/api/animals', h(async (req, res) => res.json(await q(`select a.id,a.tag,a.name,a.sex,a.status,b.name as batch,b.kind,(select value from animal_events w where w.animal_id=a.id and w.type='weight' and not w.voided order by w.date desc,w.id desc limit 1) as weight from animals a join batches b on b.id=a.batch_id where a.farm_id=any($1) and ($2::int is null or a.batch_id=$2::int) order by (a.status<>'active'), a.tag`, [req.farms, req.query.batch || null]))));
app.post('/api/animals', mgr, h(async (req, res) => {
  if (!one(req, res)) return;
  const b = req.body, tag = String(b.tag || '').trim().slice(0, 30);
  if (!tag) return res.status(400).json({ error: 'Enter the animal tag or number' });
  const [g] = await q(`select id from batches where id=$1 and farm_id=$2 and kind in ('goat','sheep')`, [b.batch_id, req.farm]);
  if (!g) return res.status(400).json({ error: 'Choose a goat or sheep group' });
  try { await q('insert into animals(batch_id,farm_id,tag,name,sex,dob,mother) values($1,$2,$3,$4,$5,$6,$7)', [g.id, req.farm, tag, String(b.name || '').slice(0, 60), ['female', 'male'].includes(b.sex) ? b.sex : null, okDate(b.dob), String(b.mother || '').slice(0, 30)]); }
  catch (e) { return res.status(400).json({ error: 'That tag is already used on this farm' }); }
  res.json({ ok: 1 });
}));
app.get('/api/animals/:id', h(async (req, res) => {
  const [a] = await q(`select a.id,a.tag,a.name,a.sex,a.mother,a.status,to_char(a.dob,'YYYY-MM-DD') as dob,b.name as batch,b.kind from animals a join batches b on b.id=a.batch_id where a.id=$1 and a.farm_id=any($2)`, [req.params.id, req.farms]);
  if (!a) return res.status(404).json({ error: 'Not found' });
  res.json({ animal: a, events: await q(`select v.id,v.type,v.value,v.note,to_char(v.date,'YYYY-MM-DD') as date,u.name as who from animal_events v left join users u on u.id=v.user_id where v.animal_id=$1 and not v.voided order by v.date desc,v.id desc`, [a.id]) });
}));
app.post('/api/animals/:id/events', h(async (req, res) => {
  const [a] = await q(`select a.id,a.tag,a.batch_id,a.farm_id,a.sex,b.kind from animals a join batches b on b.id=a.batch_id where a.id=$1 and a.farm_id=any($2)`, [req.params.id, req.farms]);
  if (!a) return res.status(404).json({ error: 'Not found' });
  const { type } = req.body, note = String(req.body.note || '').trim().slice(0, 300), date = req.body.date || kday(), value = req.body.value === '' || req.body.value == null ? null : +req.body.value;
  if (!['weight', 'health', 'breeding', 'birth', 'note'].includes(type)) return res.status(400).json({ error: 'Choose what happened' });
  const de = dateErr(req, date); if (de) return res.status(400).json({ error: de });
  if (type === 'weight' && !(value > 0 && value <= 2000)) return res.status(400).json({ error: 'Enter the weight in kg' });
  if (type !== 'weight' && !note) return res.status(400).json({ error: 'Write a short note' });
  await q('insert into animal_events(animal_id,type,date,value,note,user_id) values($1,$2,$3,$4,$5,$6)', [a.id, type, date, type === 'weight' ? value : null, note, req.user.id]);
  if (type === 'breeding' && a.sex !== 'male' && ['goat', 'sheep'].includes(a.kind)) await q('insert into reminders(batch_id,title,due,repeat_days,note,farm_id) values($1,$2,$3::date+$4::int,0,$5,$6)', [a.batch_id, 'Expected birth: ' + a.tag, date, a.kind === 'goat' ? 150 : 147, 'Mated ' + date + '. ' + note.slice(0, 100), a.farm_id]);
  res.json({ ok: 1 });
}));
app.delete('/api/animals/:id/events/:eid', mgr, h(async (req, res) => {
  await q('update animal_events set voided=true where id=$1 and animal_id in (select id from animals where id=$2 and farm_id=any($3))', [req.params.eid, req.params.id, req.farms]);
  await audit(req, 'animal record removed', 'Animal id ' + req.params.id + ', record ' + req.params.eid); res.json({ ok: 1 });
}));
app.put('/api/animals/:id/status', mgr, h(async (req, res) => {
  const st = req.body.status;
  if (!['active', 'sold', 'died', 'missing'].includes(st)) return res.status(400).json({ error: 'Choose a status' });
  const r = await q('update animals set status=$2 where id=$1 and farm_id=any($3) returning id', [req.params.id, st, req.farms]);
  if (r.length) await q(`insert into animal_events(animal_id,type,date,note,user_id) values($1,'note',$2,$3,$4)`, [req.params.id, kday(), 'Status changed to ' + st, req.user.id]);
  res.json({ ok: 1 });
}));

const port = process.env.PORT || 3000;
init().then(() => app.listen(port, () => console.log('Farm app running on ' + port))).catch(e => { console.error(e); process.exit(1); });
